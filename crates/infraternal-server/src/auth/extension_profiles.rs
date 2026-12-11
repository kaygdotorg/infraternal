//! Approve a browser installation for the current web session, then prove its key without cookies.
//!
//! ## Terminals through the extension (#580 U7a-1, #784)
//!
//! A linked installation (a "profile") can open a terminal over the browser mesh. The product tab
//! asks for a one-use terminal ticket (`POST {PATH}/terminal`, its cookie and exact Origin), bound
//! to the account, the web session that approved the profile, the profile, the host and, for a
//! reattach, the terminal session. The extension then proves the profile key over each request
//! that spends it: `{PATH}/pin` reads the host's key without spending it, and
//! `POST /v1/mesh/browser-lease` spends it (`crate::browser_mesh`). The relay admits the lease
//! that follows by its profile scope ([`extension_profile_scope`]) for as long as the profile and
//! its approving web session stay live: removing the profile (disconnect, or sign-out of that
//! session) drops its tickets and ends its live relays.
//!
//! The pause a person sets in the extension lives only in the extension (the server never hears
//! of it); a paused extension signs nothing and closes its own terminals.
use super::{Auth, B64, Engine, crypto, http};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    routing::post,
};
use infraternal_sig::{
    BROWSER_EXTENSION_CONTEXT, PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, Signature,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use tokio::sync::watch;
use uuid::Uuid;

/// Cap one-use approvals across all sessions of one account.
const MAX_APPROVALS: usize = 64;
/// Cap linked browser profiles across all sessions of one account.
const MAX_PROFILES: usize = 64;
/// Leave only a short window to redeem a browser approval.
const APPROVAL_SECONDS: i64 = 60;
/// Cap unspent terminal tickets across all sessions of one account, as approvals are capped.
const MAX_TERMINAL_TICKETS: usize = MAX_APPROVALS;
/// A terminal ticket lives as long as an approval: long enough to pin and lease, short enough
/// that a ticket that leaked from the tab is useless soon after.
const TERMINAL_TICKET_SECONDS: i64 = 60;
/// The domain of the relay scope derived from a profile id. Distinct from the cookie session's
/// domain in `crate::browser_mesh`, so no profile scope can equal a cookie scope.
const PROFILE_SCOPE_DOMAIN: &[u8] = b"infraternal.browser.extension-profile.v1";
/// Use one route prefix for handlers and source admission.
const PATH: &str = "/v1/mesh/browser-extension";
/// Bounds the JSON key and its field without accepting large approval bodies.
const MAX_BODY_BYTES: usize = 4096;
/// Return the exact HTTP status when profile authority is denied.
type HttpResult<T> = Result<T, StatusCode>;

/// The runtime applies separate source admission to browser and proof requests.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtensionProfileRoute {
    /// A product tab's request: its cookie and exact Origin.
    Browser,
    /// A request the extension proves with its profile key (`redeem` and `pin`): no cookie, the
    /// proof budget per source.
    Redeem,
}

/// Classify the whole profile route family so new handlers inherit admission.
pub(crate) fn extension_profile_route(path: &str) -> Option<ExtensionProfileRoute> {
    let action = path.strip_prefix(PATH)?.strip_prefix('/')?;
    Some(if matches!(action, "redeem" | "pin") {
        ExtensionProfileRoute::Redeem
    } else {
        ExtensionProfileRoute::Browser
    })
}

/// This first admission slice keeps grants within one server process. A restart drops all grants.
#[derive(Default)]
pub(super) struct Profiles(Mutex<Grants>);

/// Keep pending and active browser authority behind the same lock.
#[derive(Default)]
struct Grants {
    approvals: HashMap<String, Approval>,
    profiles: HashMap<String, Profile>,
    /// Unspent terminal tickets by ticket hash.
    terminals: HashMap<String, TerminalTicket>,
}

/// Bind authority to both an account and the cookie used to create it.
#[derive(Clone, PartialEq, Eq)]
struct WebSession {
    user: String,
    hash: String,
}

/// Hold a public key until its approving session redeems the ticket or expires.
#[derive(Clone)]
struct Approval {
    session: WebSession,
    key: [u8; PUBLIC_KEY_BYTES],
    expires: i64,
}

/// Bind a linked installation to the session that approved it.
struct Profile {
    session: WebSession,
    key: [u8; PUBLIC_KEY_BYTES],
    expires: i64,
    /// The relay scope of this profile's terminals ([`extension_profile_scope`]), kept so the
    /// relay finds the profile without hashing every id.
    scope: [u8; 16],
    /// Never sent on: it is dropped with the profile, which ends every relay that subscribed.
    ended: watch::Sender<()>,
}

impl Profile {
    /// A newly linked installation `id` with key `key`, approved by `session` until `expires`.
    fn new(id: &str, session: WebSession, key: &[u8; PUBLIC_KEY_BYTES], expires: i64) -> Self {
        Self {
            session,
            key: *key,
            expires,
            scope: extension_profile_scope(id),
            ended: watch::channel(()).0,
        }
    }
}

/// One unspent terminal ticket: what the tab asked to open, and for whom.
struct TerminalTicket {
    /// The web session that minted it, which is also the session that approved the profile.
    session: WebSession,
    /// The profile whose key must prove every use.
    profile: String,
    /// The host the terminal is on.
    host: Uuid,
    /// The terminal session to reattach, or `None` for a new shell.
    attach: Option<Uuid>,
    /// When the ticket stops working.
    expires: i64,
}

/// The relay scope of the terminals one browser profile opens: the first 16 bytes of
/// `SHA-256(domain ":" id)`, the construction `crate::browser_mesh` uses for its cookie scopes,
/// under the profile's own domain. The lease carries it and the relay looks the profile up by it.
pub(crate) fn extension_profile_scope(id: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(PROFILE_SCOPE_DOMAIN);
    hasher.update(b":");
    hasher.update(id.as_bytes());
    let mut scope = [0_u8; 16];
    scope.copy_from_slice(&hasher.finalize()[..16]);
    scope
}

/// What an extension terminal request may do once its ticket and proof verified.
#[derive(Clone, Copy)]
pub(crate) enum TerminalUse {
    /// Read the key of `host` to pin it. Does not spend the ticket.
    Pin {
        /// The host the request names.
        host: Uuid,
    },
    /// Lease a link to `host`, for a new shell or to reattach `attach`. Spends the ticket.
    Lease {
        /// The host the request names.
        host: Uuid,
        /// The terminal session the request names, if any.
        attach: Option<Uuid>,
    },
}

impl TerminalUse {
    /// The action word signed into the proof's transcript.
    fn action(self) -> &'static str {
        match self {
            Self::Pin { .. } => "pin",
            Self::Lease { .. } => "lease",
        }
    }

    /// Whether the request names exactly what the ticket was minted for. A pin names only the
    /// host; a lease names the host and the same terminal session (or none, for a new shell).
    fn matches(self, ticket: &TerminalTicket) -> bool {
        match self {
            Self::Pin { host } => host == ticket.host,
            Self::Lease { host, attach } => host == ticket.host && attach == ticket.attach,
        }
    }
}

/// A verified extension terminal request: who asks, under which web session and profile.
pub(crate) struct ExtensionTerminal {
    /// The account.
    pub(crate) user: String,
    /// The hash of the web session that approved the profile and minted the ticket. The
    /// terminal checks and the terminal's record use it as a cookie lease uses its cookie's.
    pub(crate) session_hash: String,
    /// The profile id, from which the lease's relay scope is derived.
    pub(crate) profile: String,
}

/// A live profile the relay admitted a stream for, with what the stream must watch.
pub(crate) struct ExtensionRelay {
    /// The account.
    pub(crate) user: String,
    /// The hash of the web session that approved the profile.
    session_hash: String,
    /// Closes when the profile is removed (disconnect, sign-out of its session, restart).
    pub(crate) ended: watch::Receiver<()>,
}

impl Profiles {
    /// Recover from an interrupted registry update by dropping all grants, as after a restart.
    fn grants(&self) -> MutexGuard<'_, Grants> {
        self.0.lock().unwrap_or_else(|poisoned| {
            let mut grants = poisoned.into_inner();
            *grants = Grants::default();
            self.0.clear_poison();
            grants
        })
    }

    /// Remove pending and completed grants and return the profile IDs from this session.
    /// Its profiles' terminal tickets go too, and their live relays end with the profiles.
    pub(super) fn revoke_session(&self, hash: &str) -> Vec<String> {
        let mut grants = self.grants();
        grants
            .approvals
            .retain(|_, grant| grant.session.hash != hash);
        let mut revoked = Vec::new();
        grants.profiles.retain(|id, profile| {
            if profile.session.hash == hash {
                revoked.push(id.clone());
                false
            } else {
                true
            }
        });
        grants
            .terminals
            .retain(|_, ticket| ticket.session.hash != hash && !revoked.contains(&ticket.profile));
        revoked
    }
}

/// Read the installation public key supplied by the browser.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    public_key: String,
}

/// Read the opaque profile ID selected by the product tab.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}

/// Read what the product tab asks a terminal ticket for.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalRequest {
    /// The linked profile that will open the terminal (`profile_id`).
    #[serde(rename = "profile_id")]
    profile: String,
    /// The host, a UUID (`target_host_id`).
    #[serde(rename = "target_host_id")]
    host: String,
    /// A terminal session to reattach, a UUID (`session_id`); absent for a new shell.
    #[serde(rename = "session_id", default)]
    session: Option<String>,
}

/// Mount the profile operations with bounded bodies and uncached replies.
pub(super) fn router(auth: Auth) -> Router {
    Router::new()
        .route(&format!("{PATH}/approve"), post(approve))
        .route(&format!("{PATH}/redeem"), post(redeem))
        .route(&format!("{PATH}/status"), post(status))
        .route(&format!("{PATH}/revoke"), post(revoke))
        .route(&format!("{PATH}/terminal"), post(terminal))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::map_response(http::no_store))
        .with_state(auth)
}

/// A web page needs the normal unlocked session and the deployment's exact Origin. With `fresh`, the session must also
/// be inside the browser admin window (D333, D423): linking a browser is an ordinary admin change. A closed window is
/// 428 through the one shared check (`Auth::fresh_session`), so the page can ask for the passkey in place and repeat.
async fn web_session(
    auth: &Auth,
    headers: &HeaderMap,
    now: i64,
    fresh: bool,
) -> HttpResult<WebSession> {
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(&*auth.origin())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let cookie = http::cookie(headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let session = if fresh {
        auth.fresh_session(cookie, now).await
    } else {
        auth.session(cookie, now).await
    }
    .map_err(|error| authority_error(&error))?;
    Ok(WebSession {
        user: session.user_id,
        hash: crypto::hash(cookie),
    })
}

/// Match session denial separately from a database or clock failure.
fn authority_error(error: &super::Error) -> StatusCode {
    match error {
        super::Error::Denied => StatusCode::UNAUTHORIZED,
        super::Error::FreshRequired => StatusCode::PRECONDITION_REQUIRED,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Decode only fixed-size unpadded `base64url` fields.
fn decode_fixed<const N: usize>(encoded: &str) -> Option<[u8; N]> {
    if encoded.len() != (N * 8).div_ceil(6) {
        return None;
    }
    B64.decode(encoded).ok()?.try_into().ok()
}

/// Read the exact RFC 10073 public key bytes carried in the JSON request.
fn public_key(body: &Key) -> HttpResult<[u8; PUBLIC_KEY_BYTES]> {
    decode_fixed(&body.public_key).ok_or(StatusCode::BAD_REQUEST)
}

/// Read the clock used to check both session and ticket expiry.
fn now(auth: &Auth) -> HttpResult<i64> {
    http::current_time(auth).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

/// Reuse the ordinary authority read. The extension never gets the session cookie.
async fn session_expiry(auth: &Auth, session: &WebSession, time: i64) -> HttpResult<i64> {
    auth.live_expiry_for_hash(session.hash.clone(), &session.user, time, ())
        .await
        .map_err(|error| authority_error(&error))
}

/// Issue a short-lived ticket for a key named by a live product session. Needs the admin window (see above).
async fn approve(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(body): Json<Key>,
) -> HttpResult<Json<Value>> {
    let time = now(&auth)?;
    let session = web_session(&auth, &headers, time, true).await?;
    let key = public_key(&body)?;
    PublicKey::from_bytes(&key).map_err(|_| StatusCode::BAD_REQUEST)?;
    let ticket = crypto::random();
    let ticket_hash = crypto::hash(&ticket);
    {
        let mut grants = auth.extension_profiles.grants();
        grants.approvals.retain(|_, grant| grant.expires > time);
        if grants
            .approvals
            .values()
            .filter(|grant| grant.session.user == session.user)
            .nth(MAX_APPROVALS - 1)
            .is_some()
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        grants.approvals.insert(
            ticket_hash.clone(),
            Approval {
                session: session.clone(),
                key,
                expires: time + APPROVAL_SECONDS,
            },
        );
    }
    // If logout committed before insertion, the database check also refuses the ticket.
    let live = async { session_expiry(&auth, &session, now(&auth)?).await }.await;
    if let Err(status) = live {
        auth.extension_profiles
            .grants()
            .approvals
            .remove(&ticket_hash);
        return Err(status);
    }
    Ok(Json(json!({ "ticket": ticket })))
}

/// Read the ticket and fixed-size composite proof before touching the registry.
fn proof_headers(headers: &HeaderMap) -> HttpResult<(&str, Signature)> {
    let ticket = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Infraternal-Extension "))
        .filter(|value| value.len() == 43)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let proof = headers
        .get("x-infraternal-proof")
        .and_then(|value| value.to_str().ok())
        .and_then(decode_fixed::<SIGNATURE_BYTES>)
        .map(Signature::from_bytes)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok((ticket, proof))
}

/// Whether `headers` carry an extension ticket and proof of the right shape: the
/// `Infraternal-Extension` ticket and a fixed-size composite proof. Routes that take the
/// ticket check this before they read or parse a body, so a request without them costs
/// nothing; [`Auth::extension_terminal`] still verifies both in full.
pub(crate) fn extension_proof_headers_well_formed(headers: &HeaderMap) -> bool {
    proof_headers(headers).is_ok()
}

/// Verify both parts of the D434 proof with the deployment-bound transcript.
fn verify_enrollment_proof(
    key: &[u8; PUBLIC_KEY_BYTES],
    transcript: &[u8],
    proof: &Signature,
) -> HttpResult<()> {
    PublicKey::from_bytes(key)
        .and_then(|key| key.verify(BROWSER_EXTENSION_CONTEXT, transcript, proof))
        .map_err(|_| StatusCode::UNAUTHORIZED)
}

/// Verify the exact bytes signed by the installation before using up the one-use ticket.
async fn redeem(
    State(auth): State<Auth>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResult<Json<Value>> {
    let (ticket, proof) = proof_headers(&headers)?;
    let time = now(&auth)?;
    let ticket_hash = crypto::hash(ticket);
    let approval = auth
        .extension_profiles
        .grants()
        .approvals
        .get(&ticket_hash)
        .filter(|grant| grant.expires > time)
        .cloned()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let body = std::str::from_utf8(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let key: Key = serde_json::from_str(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if public_key(&key)? != approval.key {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let transcript = serde_json::to_vec(&[
        BROWSER_EXTENSION_CONTEXT,
        &*auth.origin(),
        "redeem",
        ticket,
        body,
    ])
    .map_err(|_| StatusCode::BAD_REQUEST)?;
    verify_enrollment_proof(&approval.key, &transcript, &proof)?;

    let expires = session_expiry(&auth, &approval.session, now(&auth)?).await?;
    let time = now(&auth)?;
    let mut grants = auth.extension_profiles.grants();
    // Recheck under the same lock used by logout. Two redemptions can verify but only one commits.
    let approved = grants
        .approvals
        .remove(&ticket_hash)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if approved.expires <= time || expires <= time {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if let Some((id, profile)) = grants
        .profiles
        .iter_mut()
        .find(|(_, profile)| profile.key == approved.key && profile.session == approved.session)
    {
        profile.expires = expires;
        return Ok(Json(json!({ "id": id })));
    }
    grants.profiles.retain(|_, profile| profile.expires > time);
    let Grants {
        profiles,
        terminals,
        ..
    } = &mut *grants;
    terminals.retain(|_, ticket| profiles.contains_key(&ticket.profile));
    if grants
        .profiles
        .values()
        .filter(|profile| profile.session.user == approved.session.user)
        .nth(MAX_PROFILES - 1)
        .is_some()
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let id = crypto::random();
    grants.profiles.insert(
        id.clone(),
        Profile::new(&id, approved.session, &approved.key, expires),
    );
    Ok(Json(json!({ "id": id })))
}

/// The tab can distinguish a live profile from stale extension storage after a restart or logout.
async fn status(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(body): Json<Id>,
) -> HttpResult<Json<Value>> {
    let time = now(&auth)?;
    let caller = web_session(&auth, &headers, time, false).await?;
    let owner = auth
        .extension_profiles
        .grants()
        .profiles
        .get(&body.id)
        .filter(|profile| profile.session.user == caller.user)
        .map(|profile| profile.session.clone())
        .ok_or(StatusCode::NOT_FOUND)?;
    let expires = match session_expiry(&auth, &owner, now(&auth)?).await {
        Err(StatusCode::UNAUTHORIZED) => return Err(StatusCode::NOT_FOUND),
        result => result?,
    };
    let mut grants = auth.extension_profiles.grants();
    let profile = grants
        .profiles
        .get_mut(&body.id)
        .ok_or(StatusCode::NOT_FOUND)?;
    profile.expires = expires;
    Ok(Json(json!({ "id": body.id })))
}

/// An authenticated account can unlink its installation from another browser session.
async fn revoke(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(body): Json<Id>,
) -> HttpResult<StatusCode> {
    let caller = web_session(&auth, &headers, now(&auth)?, false).await?;
    let mut grants = auth.extension_profiles.grants();
    let key = grants
        .profiles
        .get(&body.id)
        .filter(|profile| profile.session.user == caller.user)
        .map(|profile| profile.key)
        .ok_or(StatusCode::NOT_FOUND)?;
    // Redeem takes its ticket under this same lock at commit. Requests
    // that already verified the proof must still find a live approval.
    grants
        .approvals
        .retain(|_, grant| grant.session.user != caller.user || grant.key != key);
    grants
        .profiles
        .retain(|_, profile| profile.session.user != caller.user || profile.key != key);
    // Dropping the profiles above ended their live relays; their unspent tickets go too.
    let Grants {
        profiles,
        terminals,
        ..
    } = &mut *grants;
    terminals.retain(|_, ticket| profiles.contains_key(&ticket.profile));
    Ok(StatusCode::NO_CONTENT)
}

/// Mint a one-use terminal ticket for a profile the calling web session approved. The tab
/// passes it to the extension, which proves the profile key over each request that uses it.
///
/// Refuses (404) a profile that is unknown, gone, another account's, or approved by another web
/// session, and (403) while the account must first add a passkey for a new address (D478 M2).
/// The ticket is bound to the session, the profile, the host and the terminal session asked
/// for, and lives [`TERMINAL_TICKET_SECONDS`].
async fn terminal(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(body): Json<TerminalRequest>,
) -> HttpResult<Json<Value>> {
    let time = now(&auth)?;
    let caller = web_session(&auth, &headers, time, false).await?;
    let host = Uuid::parse_str(&body.host).map_err(|_| StatusCode::BAD_REQUEST)?;
    let attach = body
        .session
        .as_deref()
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    // D478 M2: during a move, no terminal path opens before the passkey for the new address.
    if !auth.may_open_app(&caller.user).await {
        return Err(StatusCode::FORBIDDEN);
    }
    let ticket = crypto::random();
    let ticket_hash = crypto::hash(&ticket);
    {
        let mut grants = auth.extension_profiles.grants();
        let Grants {
            profiles,
            terminals,
            ..
        } = &mut *grants;
        terminals
            .retain(|_, ticket| ticket.expires > time && profiles.contains_key(&ticket.profile));
        // One web session both approved the profile and asks now: the ticket then has exactly
        // one session whose end revokes it.
        profiles
            .get(&body.profile)
            .filter(|profile| profile.session == caller && profile.expires > time)
            .ok_or(StatusCode::NOT_FOUND)?;
        if terminals
            .values()
            .filter(|ticket| ticket.session.user == caller.user)
            .nth(MAX_TERMINAL_TICKETS - 1)
            .is_some()
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        terminals.insert(
            ticket_hash.clone(),
            TerminalTicket {
                session: caller.clone(),
                profile: body.profile,
                host,
                attach,
                expires: time + TERMINAL_TICKET_SECONDS,
            },
        );
    }
    // If sign-out committed before insertion, the database check also refuses the ticket.
    let live = async { session_expiry(&auth, &caller, now(&auth)?).await }.await;
    if let Err(status) = live {
        auth.extension_profiles
            .grants()
            .terminals
            .remove(&ticket_hash);
        return Err(status);
    }
    Ok(Json(json!({ "ticket": ticket })))
}

impl Auth {
    /// Verify an extension terminal request and, for a lease, spend its ticket.
    ///
    /// `headers` carry `authorization: Infraternal-Extension <ticket>` and `x-infraternal-proof`,
    /// the profile key's D434 composite signature over the JSON transcript
    /// `[BROWSER_EXTENSION_CONTEXT, origin, action, ticket, body]` (as `redeem` checks it), with
    /// `body` the exact request bytes. The ticket must be unexpired, its profile still linked, and
    /// the request must name what the ticket was minted for (`wants`). The approving web session
    /// must still be live and unlocked. A lease removes the ticket under the same lock that
    /// disconnect and sign-out take, so of two concurrent uses only one spends it.
    ///
    /// # Errors
    /// `401` for a missing, unknown, expired, spent or revoked ticket, a bad proof, or an ended
    /// web session; `403` for a request naming another host or session; `400` for a body that is
    /// not UTF-8; `503` when the clock or the session store cannot be read.
    pub(crate) async fn extension_terminal(
        &self,
        headers: &HeaderMap,
        wants: TerminalUse,
        body: &[u8],
    ) -> HttpResult<ExtensionTerminal> {
        let (ticket, proof) = proof_headers(headers)?;
        let time = now(self)?;
        let ticket_hash = crypto::hash(ticket);
        let (session, profile, key, matches) = {
            let grants = self.extension_profiles.grants();
            let minted = grants
                .terminals
                .get(&ticket_hash)
                .filter(|minted| minted.expires > time)
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let key = grants
                .profiles
                .get(&minted.profile)
                .filter(|profile| profile.session == minted.session && profile.expires > time)
                .map(|profile| profile.key)
                .ok_or(StatusCode::UNAUTHORIZED)?;
            (
                minted.session.clone(),
                minted.profile.clone(),
                key,
                wants.matches(minted),
            )
        };
        let body = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let transcript = serde_json::to_vec(&[
            BROWSER_EXTENSION_CONTEXT,
            &*self.origin(),
            wants.action(),
            ticket,
            body,
        ])
        .map_err(|_| StatusCode::BAD_REQUEST)?;
        verify_enrollment_proof(&key, &transcript, &proof)?;
        if !matches {
            return Err(StatusCode::FORBIDDEN);
        }
        let expires = session_expiry(self, &session, now(self)?).await?;
        let time = now(self)?;
        let mut grants = self.extension_profiles.grants();
        // Recheck under the lock that disconnect and sign-out take: a profile removed or a
        // ticket spent since the reads above refuses here.
        let unspent = grants
            .terminals
            .get(&ticket_hash)
            .is_some_and(|minted| minted.expires > time);
        if !unspent || expires <= time {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let linked = grants
            .profiles
            .get_mut(&profile)
            .filter(|linked| linked.session == session && linked.key == key)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        // A profile in use stays linked as long as its session, as `status` keeps it.
        linked.expires = expires;
        if matches!(wants, TerminalUse::Lease { .. }) {
            grants.terminals.remove(&ticket_hash);
        }
        Ok(ExtensionTerminal {
            user: session.user,
            session_hash: session.hash,
            profile,
        })
    }

    /// Find the live profile whose terminals carry relay scope `scope`, and subscribe to its
    /// removal under the lock that removes it, so a disconnect or sign-out that lands after
    /// this call still ends the stream. `None` for any scope that is not a live profile's.
    pub(crate) fn extension_relay(&self, scope: [u8; 16]) -> Option<ExtensionRelay> {
        let time = now(self).ok()?;
        let grants = self.extension_profiles.grants();
        grants
            .profiles
            .values()
            .find(|profile| profile.scope == scope && profile.expires > time)
            .map(|profile| ExtensionRelay {
                user: profile.session.user.clone(),
                session_hash: profile.session.hash.clone(),
                ended: profile.ended.subscribe(),
            })
    }

    /// Whether a relay admitted by [`Self::extension_relay`] may go on: its profile is still
    /// linked, its approving web session still live and unlocked, and the account may open the
    /// app (D478 M2). Call it after subscribing to the account's revocation events, and again
    /// on each event.
    pub(crate) async fn extension_relay_live(&self, relay: &ExtensionRelay) -> bool {
        if relay.ended.has_changed().is_err() {
            return false;
        }
        let Ok(time) = now(self) else {
            return false;
        };
        let session = WebSession {
            user: relay.user.clone(),
            hash: relay.session_hash.clone(),
        };
        session_expiry(self, &session, time).await.is_ok()
            && self.may_open_app(&relay.user).await
            && relay.ended.has_changed().is_ok()
    }
}

/// Shortcuts for tests elsewhere in the crate (the browser mesh routes) that need a linked
/// profile and a ticket without driving the product tab's routes.
#[cfg(test)]
impl Auth {
    /// Link `key` as a browser profile of `user`, approved by the web session whose cookie is
    /// `token` and live until `expires`, as `approve` and `redeem` would. Returns its id.
    pub(crate) fn test_link_extension_profile(
        &self,
        user: &str,
        token: &str,
        key: &[u8; PUBLIC_KEY_BYTES],
        expires: i64,
    ) -> String {
        let id = crypto::random();
        let session = WebSession {
            user: user.to_owned(),
            hash: crypto::hash(token),
        };
        self.extension_profiles
            .grants()
            .profiles
            .insert(id.clone(), Profile::new(&id, session, key, expires));
        id
    }

    /// Mint a terminal ticket for `profile` as the `terminal` route would, for `host` and
    /// `attach`, live until `expires`. Returns the ticket.
    pub(crate) fn test_extension_terminal_ticket(
        &self,
        profile: &str,
        host: Uuid,
        attach: Option<Uuid>,
        expires: i64,
    ) -> String {
        let ticket = crypto::random();
        let mut grants = self.extension_profiles.grants();
        let session = grants.profiles[profile].session.clone();
        grants.terminals.insert(
            crypto::hash(&ticket),
            TerminalTicket {
                session,
                profile: profile.to_owned(),
                host,
                attach,
                expires,
            },
        );
        ticket
    }
}

/// Sign `body` for `action` with `ticket` the way the extension's `sign()` does
/// (`apps/browser-extension/src/profile.ts`), and return the two request headers.
#[cfg(test)]
pub(crate) fn test_extension_proof(
    key: &infraternal_sig::SecretKey,
    origin: &str,
    action: &str,
    ticket: &str,
    body: &str,
) -> HeaderMap {
    let transcript =
        serde_json::to_vec(&[BROWSER_EXTENSION_CONTEXT, origin, action, ticket, body]).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Infraternal-Extension {ticket}").parse().unwrap(),
    );
    headers.insert(
        "x-infraternal-proof",
        B64.encode(
            key.sign(BROWSER_EXTENSION_CONTEXT, &transcript)
                .unwrap()
                .as_bytes(),
        )
        .parse()
        .unwrap(),
    );
    headers
}

/// Exercise the profile routes through the same admission layer used in production.
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        extract::ConnectInfo,
        http::Request,
        response::Response,
    };
    use infraternal_sig::SecretKey;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    /// Use one fixture origin for web requests and signed transcripts.
    const ORIGIN: &str = "https://auth.example.test";
    /// Keep the fixture clock fixed across ticket and cookie checks.
    const NOW: i64 = 1_800_000_000;

    /// Produce a public key with the same wire encoding the extension sends.
    fn enrollment_body(key: &SecretKey) -> String {
        json!({"public_key": B64.encode(key.public_key().to_bytes())}).to_string()
    }

    /// An interrupted write must leave no approval available for later redemption.
    #[test]
    fn interrupted_registry_update_clears_authority() {
        let registry = Profiles::default();
        let interrupted = std::panic::catch_unwind(|| {
            let mut grants = registry.grants();
            grants.approvals.insert(
                "ticket".to_owned(),
                Approval {
                    session: WebSession {
                        user: "account".to_owned(),
                        hash: "session".to_owned(),
                    },
                    key: [0; PUBLIC_KEY_BYTES],
                    expires: NOW,
                },
            );
            panic!("interrupted registry update");
        });
        assert!(interrupted.is_err());
        assert!(registry.grants().approvals.is_empty());
        assert!(!registry.0.is_poisoned());
    }

    /// Reject the old proof length and require both halves of the complete signature.
    #[test]
    fn enrollment_proof_requires_both_signature_components() {
        let transcript = b"browser profile transcript";
        let key = SecretKey::generate().unwrap();
        let public = key.public_key().to_bytes();
        let proof = key.sign(BROWSER_EXTENSION_CONTEXT, transcript).unwrap();
        assert_eq!(verify_enrollment_proof(&public, transcript, &proof), Ok(()));
        for index in [0, SIGNATURE_BYTES - 1] {
            let mut bytes = *proof.as_bytes();
            bytes[index] ^= 1;
            assert_eq!(
                verify_enrollment_proof(&public, transcript, &Signature::from_bytes(bytes)),
                Err(StatusCode::UNAUTHORIZED)
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Infraternal-Extension {}", "t".repeat(43))
                .parse()
                .unwrap(),
        );
        headers.insert(
            "x-infraternal-proof",
            B64.encode([0_u8; 64]).parse().unwrap(),
        );
        assert!(matches!(
            proof_headers(&headers),
            Err(StatusCode::UNAUTHORIZED)
        ));
    }

    /// Send a profile operation with a trusted loopback source.
    async fn post(app: &Router, action: &str, headers: &HeaderMap, body: &str) -> Response {
        send(app, &format!("{PATH}/{action}"), headers, body, true).await
    }

    /// Choose whether an auth request has a trusted connection address.
    async fn send(
        app: &Router,
        path: &str,
        headers: &HeaderMap,
        body: &str,
        connected: bool,
    ) -> Response {
        let mut request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        request.headers_mut().extend(headers.clone());
        if connected {
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
        }
        app.clone().oneshot(request).await.unwrap()
    }

    /// Read one string from an uncached profile response.
    async fn field(response: Response, field: &str) -> String {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()[field]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Create two unlocked browser sessions for the same test account.
    async fn fixture() -> (Auth, String, HeaderMap, HeaderMap) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let auth = Auth::new(pool.clone(), "auth.example.test", ORIGIN)
            .await
            .unwrap();
        auth.set_test_http_time(NOW);
        let token = "s".repeat(43);
        let other = "t".repeat(43);
        let expiry = NOW + 30 * 86_400;
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('u','owner',1,'unused','owner','Owner')")
            .execute(&pool).await.unwrap();
        for (value, seq) in [(&token, 1), (&other, 2)] {
            sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,login_sequence,unlocked) VALUES (?,'u','browser',?,?,?,1)")
                .bind(crypto::hash(value)).bind(expiry).bind(NOW).bind(seq)
                .execute(&pool).await.unwrap();
        }
        let web_headers = |value: &str, seq| {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
            headers.insert(
                header::COOKIE,
                format!("__Host-infraternal-session-{seq}-{expiry}={value}")
                    .parse()
                    .unwrap(),
            );
            headers
        };
        let web = web_headers(&token, 1);
        let observer = web_headers(&other, 2);
        (auth, token, web, observer)
    }

    /// Sign the exact transcript the extension sends to redeem an approval.
    fn signed(key: &SecretKey, ticket: &str, signed_body: &str) -> HeaderMap {
        let transcript = serde_json::to_vec(&[
            BROWSER_EXTENSION_CONTEXT,
            ORIGIN,
            "redeem",
            ticket,
            signed_body,
        ])
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Infraternal-Extension {ticket}").parse().unwrap(),
        );
        headers.insert(
            "x-infraternal-proof",
            B64.encode(
                key.sign(BROWSER_EXTENSION_CONTEXT, &transcript)
                    .unwrap()
                    .as_bytes(),
            )
            .parse()
            .unwrap(),
        );
        headers
    }

    /// Approving needs the admin window: a closed window answers 428 and a new tap lets the same request through.
    #[tokio::test]
    async fn approve_needs_the_admin_window_and_a_new_tap_reopens_it() {
        let (auth, token, web, _) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth.clone());
        let body = enrollment_body(&SecretKey::generate().unwrap());
        let window = auth.admin_window.seconds();
        sqlx::query("UPDATE sessions SET fresh=? WHERE token_hash=?")
            .bind(NOW - window - 1)
            .bind(crypto::hash(&token))
            .execute(&auth.pool)
            .await
            .unwrap();
        assert_eq!(
            post(&app, "approve", &web, &body).await.status(),
            StatusCode::PRECONDITION_REQUIRED
        );
        sqlx::query("UPDATE sessions SET fresh=? WHERE token_hash=?")
            .bind(NOW)
            .bind(crypto::hash(&token))
            .execute(&auth.pool)
            .await
            .unwrap();
        assert_eq!(
            post(&app, "approve", &web, &body).await.status(),
            StatusCode::OK
        );
    }

    /// Prove that a valid ticket redeems once and session changes remove its authority.
    #[tokio::test]
    async fn profile_proof_is_one_use_and_sign_out_revokes_pending_and_active_profiles() {
        let (auth, _, web, observer) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth.clone());
        let key = SecretKey::generate().unwrap();
        let body = enrollment_body(&key);
        let signed = |ticket: &str, body: &str| signed(&key, ticket, body);

        let mut cross_site = web.clone();
        cross_site.insert(
            header::ORIGIN,
            "https://other.example.test".parse().unwrap(),
        );
        assert_eq!(
            post(&app, "approve", &cross_site, &body).await.status(),
            StatusCode::FORBIDDEN
        );
        let ticket = field(post(&app, "approve", &web, &body).await, "ticket").await;
        let tampered = format!(" {body}");
        assert_eq!(
            post(&app, "redeem", &signed(&ticket, &body), &tampered)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        assert_eq!(
            post(&app, "redeem", &observer, &body).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let proof = signed(&ticket, &body);
        let mut proof_with_cookie = proof.clone();
        proof_with_cookie.insert(header::COOKIE, observer[header::COOKIE].clone());
        let redeemed = post(&app, "redeem", &proof_with_cookie, &body).await;
        assert!(
            !redeemed.headers().contains_key(header::SET_COOKIE),
            "proof redemption must not refresh an incidental session cookie"
        );
        let id = field(redeemed, "id").await;
        assert_eq!(
            post(&app, "redeem", &proof, &body).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let id_body = json!({ "id": id }).to_string();
        assert_eq!(
            field(post(&app, "status", &observer, &id_body).await, "id").await,
            id
        );

        let earlier = field(post(&app, "approve", &observer, &body).await, "ticket").await;
        assert_eq!(
            post(&app, "revoke", &observer, &id_body).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            post(&app, "status", &observer, &id_body).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            post(&app, "redeem", &signed(&earlier, &body), &body)
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "an approval from another session of the same account survived unlink"
        );
        let again = field(post(&app, "approve", &web, &body).await, "ticket").await;
        let active_id = field(
            post(&app, "redeem", &signed(&again, &body), &body).await,
            "id",
        )
        .await;
        let pending = field(post(&app, "approve", &web, &body).await, "ticket").await;
        let other_ticket = field(post(&app, "approve", &observer, &body).await, "ticket").await;
        let other_id = field(
            post(&app, "redeem", &signed(&other_ticket, &body), &body).await,
            "id",
        )
        .await;

        let logout = send(&app, "/auth/logout", &web, "{}", true).await;
        assert_eq!(logout.status(), StatusCode::OK);
        let response: Value =
            serde_json::from_slice(&to_bytes(logout.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(
            response["extension_profile_ids"],
            json!([active_id]),
            "logout must report only the profiles whose cookie sessions it revoked"
        );
        let other_body = json!({ "id": other_id }).to_string();
        assert_eq!(
            post(&app, "status", &observer, &other_body).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            post(&app, "redeem", &signed(&pending, &body), &body)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let active_body = json!({ "id": active_id }).to_string();
        assert_eq!(
            post(&app, "status", &observer, &active_body).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    /// One account can fill its own limits without using another account's slots.
    #[tokio::test]
    async fn profile_limits_are_scoped_to_the_approving_account() {
        let (auth, _, web, _) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth.clone());
        let key = SecretKey::generate().unwrap();
        let body = enrollment_body(&key);
        let another = WebSession {
            user: "another".to_owned(),
            hash: "other-session".to_owned(),
        };
        {
            let mut grants = auth.extension_profiles.grants();
            for index in 0..MAX_APPROVALS {
                grants.approvals.insert(
                    format!("other-approval-{index}"),
                    Approval {
                        session: another.clone(),
                        key: key.public_key().to_bytes(),
                        expires: NOW + 60,
                    },
                );
            }
            for index in 0..MAX_PROFILES {
                let id = format!("other-profile-{index}");
                let profile =
                    Profile::new(&id, another.clone(), &key.public_key().to_bytes(), NOW + 60);
                grants.profiles.insert(id, profile);
            }
        }
        let ticket = field(post(&app, "approve", &web, &body).await, "ticket").await;
        let id = field(
            post(&app, "redeem", &signed(&key, &ticket, &body), &body).await,
            "id",
        )
        .await;

        let next_key = SecretKey::generate().unwrap();
        let next_body = enrollment_body(&next_key);
        let next_ticket = field(post(&app, "approve", &web, &next_body).await, "ticket").await;
        {
            let mut grants = auth.extension_profiles.grants();
            let owner = grants.profiles[&id].session.clone();
            for index in 1..MAX_PROFILES {
                let id = format!("owner-profile-{index}");
                let profile =
                    Profile::new(&id, owner.clone(), &key.public_key().to_bytes(), NOW + 60);
                grants.profiles.insert(id, profile);
            }
            for index in 1..MAX_APPROVALS {
                grants.approvals.insert(
                    format!("owner-approval-{index}"),
                    Approval {
                        session: owner.clone(),
                        key: key.public_key().to_bytes(),
                        expires: NOW + 60,
                    },
                );
            }
        }
        assert_eq!(
            post(&app, "approve", &web, &next_body).await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            post(
                &app,
                "redeem",
                &signed(&next_key, &next_ticket, &next_body),
                &next_body
            )
            .await
            .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    /// Reject profile operations without a trusted connection address.
    #[tokio::test]
    async fn profile_routes_require_production_source_admission() {
        let (auth, _, web, _) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth);
        for action in ["approve", "status", "revoke", "redeem"] {
            let path = format!("{PATH}/{action}");
            assert_eq!(
                send(&app, &path, &web, "{}", false).await.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{action} accepted without a trusted connection address"
            );
        }
    }

    /// Keep profile and proof rate limits separate from other sign-in work.
    #[tokio::test]
    async fn profile_and_cookie_free_redemption_limits_leave_other_auth_actions_admitted() {
        let (auth, _, web, observer) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth);
        let enrollment = enrollment_body(&SecretKey::generate().unwrap());
        let unknown = json!({ "id": "p".repeat(43) }).to_string();
        for _ in 0..10 {
            assert_eq!(
                post(&app, "redeem", &web, &enrollment).await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            post(&app, "redeem", &observer, &enrollment).await.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "changing the web session did not throttle the source's redemption lane"
        );
        assert_eq!(
            post(&app, "approve", &web, &enrollment).await.status(),
            StatusCode::OK
        );
        for _ in 1..60 {
            assert_eq!(
                post(&app, "status", &web, &unknown).await.status(),
                StatusCode::NOT_FOUND
            );
        }
        for (action, body) in [
            ("approve", enrollment.as_str()),
            ("status", unknown.as_str()),
            ("revoke", unknown.as_str()),
        ] {
            assert_eq!(
                post(&app, action, &web, body).await.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "{action} bypassed its session's profile limit"
            );
        }
        assert_eq!(
            post(&app, "approve", &observer, &enrollment).await.status(),
            StatusCode::OK
        );
        let mut anonymous = web.clone();
        anonymous.remove(header::COOKIE);
        let login = send(&app, "/auth/login-start", &anonymous, "{}", true).await;
        assert_eq!(login.status(), StatusCode::OK);
        let start = send(
            &app,
            "/auth/device-start",
            &web,
            r#"{"device":"test laptop","scopes":["hosts:read"]}"#,
            true,
        )
        .await;
        let code = field(start, "user_code").await;
        let approval = json!({ "code": code }).to_string();
        assert_eq!(
            send(&app, "/auth/device-inspect", &web, &approval, true)
                .await
                .status(),
            StatusCode::OK
        );
    }

    /// Link a new key through the real approve and redeem routes; returns the key and profile id.
    async fn linked(app: &Router, web: &HeaderMap) -> (SecretKey, String) {
        let key = SecretKey::generate().unwrap();
        let body = enrollment_body(&key);
        let ticket = field(post(app, "approve", web, &body).await, "ticket").await;
        let id = field(
            post(app, "redeem", &signed(&key, &ticket, &body), &body).await,
            "id",
        )
        .await;
        (key, id)
    }

    /// The body the tab sends to mint a terminal ticket.
    fn terminal_body(profile: &str, host: Uuid, session: Option<Uuid>) -> String {
        match session {
            Some(session) => json!({
                "profile_id": profile, "target_host_id": host, "session_id": session,
            }),
            None => json!({ "profile_id": profile, "target_host_id": host }),
        }
        .to_string()
    }

    /// A lease body as the browser-peer package sends it.
    fn lease_body(host: Uuid, session: Option<Uuid>) -> String {
        let mut body = json!({
            "wg_public_key": B64.encode([1_u8; 32]),
            "proof_commitment": B64.encode([2_u8; 32]),
            "target_host_id": host,
        });
        if let Some(session) = session {
            body["session_id"] = json!(session);
        }
        body.to_string()
    }

    /// Ask the verifier the lease and pin routes use.
    async fn use_ticket(
        auth: &Auth,
        key: &SecretKey,
        action: &str,
        ticket: &str,
        wants: TerminalUse,
        body: &str,
    ) -> Result<ExtensionTerminal, StatusCode> {
        let headers = test_extension_proof(key, ORIGIN, action, ticket, body);
        auth.extension_terminal(&headers, wants, body.as_bytes())
            .await
    }

    /// A terminal ticket pins as often as needed, leases once, names exactly one host and
    /// terminal session, and accepts only a proof over its own action, body, origin and ticket.
    #[tokio::test]
    async fn terminal_ticket_is_one_use_bound_to_its_host_and_proved_over_every_part() {
        let (auth, _, web, _) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth.clone());
        let (key, id) = linked(&app, &web).await;
        let (host, other_host) = (Uuid::new_v4(), Uuid::new_v4());
        let ticket = field(
            post(&app, "terminal", &web, &terminal_body(&id, host, None)).await,
            "ticket",
        )
        .await;
        assert_eq!(ticket.len(), 43);

        let pin = json!({ "host_id": host }).to_string();
        for _ in 0..2 {
            let pinned = use_ticket(&auth, &key, "pin", &ticket, TerminalUse::Pin { host }, &pin)
                .await
                .unwrap();
            assert_eq!(pinned.profile, id);
        }
        let other_pin = json!({ "host_id": other_host }).to_string();
        assert_eq!(
            use_ticket(
                &auth,
                &key,
                "pin",
                &ticket,
                TerminalUse::Pin { host: other_host },
                &other_pin
            )
            .await
            .err(),
            Some(StatusCode::FORBIDDEN),
            "a ticket for one host pinned another"
        );

        let lease = lease_body(host, None);
        let wants = TerminalUse::Lease { host, attach: None };
        let other = lease_body(other_host, None);
        assert_eq!(
            use_ticket(
                &auth,
                &key,
                "lease",
                &ticket,
                TerminalUse::Lease {
                    host: other_host,
                    attach: None
                },
                &other
            )
            .await
            .err(),
            Some(StatusCode::FORBIDDEN),
            "a ticket for one host leased another"
        );
        let attach = TerminalUse::Lease {
            host,
            attach: Some(Uuid::new_v4()),
        };
        assert_eq!(
            use_ticket(&auth, &key, "lease", &ticket, attach, &lease)
                .await
                .err(),
            Some(StatusCode::FORBIDDEN),
            "a ticket for a new shell reattached a session"
        );

        // A proof over anything but this action, body, origin and ticket fails.
        let wrong = |headers: HeaderMap, sent: &'static str| {
            let auth = auth.clone();
            async move {
                let body = if sent == "lease" {
                    lease_body(host, None)
                } else {
                    sent.to_owned()
                };
                auth.extension_terminal(&headers, wants, body.as_bytes())
                    .await
                    .err()
            }
        };
        let other_ticket = auth.test_extension_terminal_ticket(&id, host, None, NOW + 60);
        let mut swapped = test_extension_proof(&key, ORIGIN, "lease", &other_ticket, &lease);
        swapped.insert(
            header::AUTHORIZATION,
            format!("Infraternal-Extension {ticket}").parse().unwrap(),
        );
        for (headers, sent, what) in [
            (
                test_extension_proof(&key, ORIGIN, "pin", &ticket, &lease),
                "lease",
                "action",
            ),
            (
                test_extension_proof(&key, ORIGIN, "lease", &ticket, &lease),
                "{}",
                "body",
            ),
            (
                test_extension_proof(&key, "https://other.example.test", "lease", &ticket, &lease),
                "lease",
                "origin",
            ),
            (swapped, "lease", "ticket"),
            (
                test_extension_proof(
                    &SecretKey::generate().unwrap(),
                    ORIGIN,
                    "lease",
                    &ticket,
                    &lease,
                ),
                "lease",
                "key",
            ),
        ] {
            assert_eq!(
                wrong(headers, sent).await,
                Some(StatusCode::UNAUTHORIZED),
                "a proof over another {what} was accepted"
            );
        }

        let leased = use_ticket(&auth, &key, "lease", &ticket, wants, &lease)
            .await
            .unwrap();
        assert_eq!(
            (leased.profile.as_str(), leased.user.as_str()),
            (id.as_str(), "u")
        );
        assert_eq!(
            use_ticket(&auth, &key, "lease", &ticket, wants, &lease)
                .await
                .err(),
            Some(StatusCode::UNAUTHORIZED),
            "a ticket leased twice"
        );
        assert_eq!(
            use_ticket(&auth, &key, "pin", &ticket, TerminalUse::Pin { host }, &pin)
                .await
                .err(),
            Some(StatusCode::UNAUTHORIZED),
            "a spent ticket still pins"
        );

        // A reattach ticket names its session, and only that session leases.
        let session = Uuid::new_v4();
        let ticket = field(
            post(
                &app,
                "terminal",
                &web,
                &terminal_body(&id, host, Some(session)),
            )
            .await,
            "ticket",
        )
        .await;
        assert_eq!(
            use_ticket(&auth, &key, "lease", &ticket, wants, &lease)
                .await
                .err(),
            Some(StatusCode::FORBIDDEN),
            "a reattach ticket opened a new shell"
        );
        let reattach = lease_body(host, Some(session));
        assert!(
            use_ticket(
                &auth,
                &key,
                "lease",
                &ticket,
                TerminalUse::Lease {
                    host,
                    attach: Some(session)
                },
                &reattach
            )
            .await
            .is_ok()
        );
    }

    /// A ticket works for 60 seconds after it is minted, then never again.
    #[tokio::test]
    async fn terminal_ticket_expires_after_sixty_seconds() {
        let (auth, _, web, _) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth.clone());
        let (key, id) = linked(&app, &web).await;
        let host = Uuid::new_v4();
        let pin = json!({ "host_id": host }).to_string();
        let ticket = field(
            post(&app, "terminal", &web, &terminal_body(&id, host, None)).await,
            "ticket",
        )
        .await;
        auth.set_test_http_time(NOW + TERMINAL_TICKET_SECONDS - 1);
        assert!(
            use_ticket(&auth, &key, "pin", &ticket, TerminalUse::Pin { host }, &pin)
                .await
                .is_ok()
        );
        auth.set_test_http_time(NOW + TERMINAL_TICKET_SECONDS);
        assert_eq!(
            use_ticket(&auth, &key, "pin", &ticket, TerminalUse::Pin { host }, &pin)
                .await
                .err(),
            Some(StatusCode::UNAUTHORIZED)
        );
        let lease = lease_body(host, None);
        assert_eq!(
            use_ticket(
                &auth,
                &key,
                "lease",
                &ticket,
                TerminalUse::Lease { host, attach: None },
                &lease
            )
            .await
            .err(),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    /// Only the web session that approved a profile mints for it, the account's unspent tickets
    /// are capped as approvals are, and nothing is minted during a move before the new passkey.
    #[tokio::test]
    async fn terminal_minting_needs_the_approving_session_a_free_slot_and_no_pending_move() {
        /// The address the server moves to.
        const NEW: &str = "https://new.example.test";
        let (auth, _, web, observer) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth.clone());
        let (_, id) = linked(&app, &web).await;
        let host = Uuid::new_v4();
        let body = terminal_body(&id, host, None);
        assert_eq!(
            post(&app, "terminal", &observer, &body).await.status(),
            StatusCode::NOT_FOUND,
            "another session of the account minted for this profile"
        );
        assert_eq!(
            post(&app, "terminal", &web, &terminal_body("p", host, None))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            post(
                &app,
                "terminal",
                &web,
                &json!({ "profile_id": id, "target_host_id": "x" }).to_string()
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        let mut cross_site = web.clone();
        cross_site.insert(header::ORIGIN, "chrome-extension://abcdef".parse().unwrap());
        assert_eq!(
            post(&app, "terminal", &cross_site, &body).await.status(),
            StatusCode::FORBIDDEN,
            "a ticket was minted without the product's own Origin"
        );
        for _ in 1..MAX_TERMINAL_TICKETS {
            auth.test_extension_terminal_ticket(&id, host, None, NOW + 60);
        }
        assert_eq!(
            post(&app, "terminal", &web, &body).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            post(&app, "terminal", &web, &body).await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // D478 M2: a move is under way and this person has no passkey for the new address.
        auth.set_addresses(
            super::super::addresses::Addresses::moving(ORIGIN, "auth.example.test", NEW).unwrap(),
        );
        auth.extension_profiles.grants().terminals.clear();
        let mut moved = web.clone();
        moved.insert(header::ORIGIN, NEW.parse().unwrap());
        assert_eq!(
            post(&app, "terminal", &moved, &body).await.status(),
            StatusCode::FORBIDDEN
        );
        sqlx::query(
            "INSERT INTO passkeys(id,user_id,credential,prf_input) VALUES ('new','u','{}','input')",
        )
        .execute(&auth.pool)
        .await
        .unwrap();
        assert_eq!(
            post(&app, "terminal", &moved, &body).await.status(),
            StatusCode::OK
        );
    }

    /// Disconnect and sign-out of the approving session take a profile's unspent tickets with
    /// it and end its live relays; the profile can then neither mint, pin nor lease.
    #[tokio::test]
    async fn a_removed_profile_loses_its_tickets_and_its_live_relays() {
        let (auth, _, web, observer) = fixture().await;
        let app = crate::runtime::test_auth_admission_router(auth.clone());
        let host = Uuid::new_v4();
        let pin = json!({ "host_id": host }).to_string();
        let lease = lease_body(host, None);
        for removal in ["disconnect", "sign-out"] {
            let (key, id) = linked(&app, &web).await;
            let body = terminal_body(&id, host, None);
            let ticket = field(post(&app, "terminal", &web, &body).await, "ticket").await;
            let mut relay = auth
                .extension_relay(extension_profile_scope(&id))
                .expect("a live profile's scope admits its relay");
            assert!(auth.extension_relay_live(&relay).await);
            assert!(
                auth.extension_relay(extension_profile_scope("another"))
                    .is_none(),
                "a scope no profile has admitted a relay"
            );

            if removal == "disconnect" {
                let id_body = json!({ "id": id }).to_string();
                assert_eq!(
                    post(&app, "revoke", &observer, &id_body).await.status(),
                    StatusCode::NO_CONTENT
                );
            } else {
                assert_eq!(
                    send(&app, "/auth/logout", &web, "{}", true).await.status(),
                    StatusCode::OK
                );
            }
            tokio::time::timeout(std::time::Duration::from_secs(5), relay.ended.changed())
                .await
                .expect("the live relay hears the profile go")
                .expect_err("the profile is gone, not changed");
            assert!(!auth.extension_relay_live(&relay).await, "{removal}");
            assert!(
                auth.extension_relay(extension_profile_scope(&id)).is_none(),
                "{removal}"
            );
            assert!(
                auth.extension_profiles.grants().terminals.is_empty(),
                "{removal}"
            );
            assert_eq!(
                use_ticket(&auth, &key, "pin", &ticket, TerminalUse::Pin { host }, &pin)
                    .await
                    .err(),
                Some(StatusCode::UNAUTHORIZED),
                "{removal}"
            );
            assert_eq!(
                use_ticket(
                    &auth,
                    &key,
                    "lease",
                    &ticket,
                    TerminalUse::Lease { host, attach: None },
                    &lease
                )
                .await
                .err(),
                Some(StatusCode::UNAUTHORIZED),
                "{removal}"
            );
            if removal == "disconnect" {
                assert_eq!(
                    post(&app, "terminal", &web, &body).await.status(),
                    StatusCode::NOT_FOUND
                );
            } else {
                assert_eq!(
                    post(&app, "terminal", &web, &body).await.status(),
                    StatusCode::UNAUTHORIZED,
                    "a signed-out session minted"
                );
            }
        }
    }

    /// The pin is a proof request: it has the redeem route's cookie-free admission lane.
    #[test]
    fn the_pin_route_is_admitted_as_a_proof_request() {
        for (path, route) in [
            (
                "/v1/mesh/browser-extension/pin",
                ExtensionProfileRoute::Redeem,
            ),
            (
                "/v1/mesh/browser-extension/redeem",
                ExtensionProfileRoute::Redeem,
            ),
            (
                "/v1/mesh/browser-extension/terminal",
                ExtensionProfileRoute::Browser,
            ),
        ] {
            assert!(extension_profile_route(path) == Some(route), "{path}");
        }
    }
}
