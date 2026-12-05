//! Approve a browser installation for the current web session, then prove its key without cookies.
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
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

/// Cap one-use approvals across all sessions of one account.
const MAX_APPROVALS: usize = 64;
/// Cap linked browser profiles across all sessions of one account.
const MAX_PROFILES: usize = 64;
/// Leave only a short window to redeem a browser approval.
const APPROVAL_SECONDS: i64 = 60;
/// Use one route prefix for handlers and source admission.
const PATH: &str = "/v1/mesh/browser-extension";
/// Bounds the JSON key and its field without accepting large approval bodies.
const MAX_BODY_BYTES: usize = 4096;
/// Return the exact HTTP status when profile authority is denied.
type HttpResult<T> = Result<T, StatusCode>;

/// The runtime applies separate source admission to browser and proof requests.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtensionProfileRoute {
    Browser,
    Redeem,
}

/// Classify the whole profile route family so new handlers inherit admission.
pub(crate) fn extension_profile_route(path: &str) -> Option<ExtensionProfileRoute> {
    let action = path.strip_prefix(PATH)?.strip_prefix('/')?;
    Some(if action == "redeem" {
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

/// Mount the profile operations with bounded bodies and uncached replies.
pub(super) fn router(auth: Auth) -> Router {
    Router::new()
        .route(&format!("{PATH}/approve"), post(approve))
        .route(&format!("{PATH}/redeem"), post(redeem))
        .route(&format!("{PATH}/status"), post(status))
        .route(&format!("{PATH}/revoke"), post(revoke))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::map_response(http::no_store))
        .with_state(auth)
}

/// A web page needs the normal unlocked session and the deployment's exact Origin.
async fn web_session(auth: &Auth, headers: &HeaderMap, now: i64) -> HttpResult<WebSession> {
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(auth.origin())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let cookie = http::cookie(headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let session = auth
        .session(cookie, now)
        .await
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

/// Linking a browser is an ordinary admin change (D333), so it needs the browser admin window: a passkey tap within
/// the configured minutes. A session whose window has closed gets 428 and the product asks for the tap in place, then
/// repeats the request. The check uses the same predicate as every governed action, so the two cannot disagree.
async fn require_admin_window(auth: &Auth, session: &WebSession, time: i64) -> HttpResult<()> {
    let fresh: bool = sqlx::query_scalar(infraternal_plugin_api::FRESH_SESSION_SQL)
        .bind(&session.hash)
        .bind(&session.user)
        .bind(time)
        .bind(time)
        .bind(auth.admin_window.seconds())
        .bind(time)
        .fetch_one(&auth.pool)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if fresh {
        Ok(())
    } else {
        Err(StatusCode::PRECONDITION_REQUIRED)
    }
}

/// Issue a short-lived ticket for a key named by a live product session. Needs the admin window (see above).
async fn approve(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(body): Json<Key>,
) -> HttpResult<Json<Value>> {
    let time = now(&auth)?;
    let session = web_session(&auth, &headers, time).await?;
    require_admin_window(&auth, &session, time).await?;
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
        auth.origin(),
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
        Profile {
            session: approved.session,
            key: approved.key,
            expires,
        },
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
    let caller = web_session(&auth, &headers, time).await?;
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
    let caller = web_session(&auth, &headers, now(&auth)?).await?;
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
    Ok(StatusCode::NO_CONTENT)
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
                grants.profiles.insert(
                    format!("other-profile-{index}"),
                    Profile {
                        session: another.clone(),
                        key: key.public_key().to_bytes(),
                        expires: NOW + 60,
                    },
                );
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
                grants.profiles.insert(
                    format!("owner-profile-{index}"),
                    Profile {
                        session: owner.clone(),
                        key: key.public_key().to_bytes(),
                        expires: NOW + 60,
                    },
                );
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
}
