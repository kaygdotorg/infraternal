//! Same-origin HTTP adapter. Cookies are capabilities; mutation requests require the pinned Origin.
#[cfg(feature = "secrets")]
use super::secrets_unlock::{self, SecretsUnlock};
use super::{Auth, Error, Wrap, device_approval::ApprovalTarget};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
#[path = "account_summary_tests.rs"]
mod account_summary_tests;
#[cfg(test)]
#[path = "http_hostname_tests.rs"]
mod hostname_tests;
/// Logout scope, replay and cookie-cap checks.
#[cfg(test)]
#[path = "http_logout_tests.rs"]
mod logout_tests;

/// Mount the POST-only `/auth/{action}` API. TLS terminates at the configured public origin.
pub fn router(auth: Auth) -> Router {
    router_with_state(HttpState::standalone(auth))
}

#[cfg(all(feature = "remote", test))]
/// Mount approved machine enrollment in isolated HTTP fixtures.
pub(crate) fn router_with_invitation_issuer(
    auth: Auth,
    invitation_issuer: Option<crate::remote_http::InvitationIssuer>,
) -> Router {
    router_with_state(HttpState {
        auth,
        invitation_issuer,
        people_removal: None,
        host_removal: None,
        #[cfg(all(feature = "ssh", feature = "remote"))]
        host_promotion: None,
        #[cfg(feature = "secrets")]
        unlock: SecretsUnlock::default(),
    })
}

#[cfg(feature = "remote")]
/// Mount the full server's machine enrollment and account removal services.
pub(crate) fn runtime_router(
    auth: Auth,
    invitation_issuer: Option<crate::remote_http::InvitationIssuer>,
    store: crate::enrollment::EnrollmentStore,
    agent: crate::embedded::EmbeddedAgent,
    hosts: crate::remote_runtime::RemoteHosts,
    host_removal: Option<crate::remote_removal::Removal>,
    #[cfg(all(feature = "ssh", feature = "remote"))] host_promotion: Option<
        crate::host_promotion_cli::CliPromotions,
    >,
) -> Router {
    router_with_state(HttpState {
        auth,
        invitation_issuer,
        people_removal: Some(super::people_removal::PeopleRemoval::new(
            store, agent, hosts,
        )),
        host_removal,
        #[cfg(all(feature = "ssh", feature = "remote"))]
        host_promotion,
        #[cfg(feature = "secrets")]
        unlock: SecretsUnlock::default(),
    })
}

/// Auth capabilities shared by HTTP requests.
#[derive(Clone)]
struct HttpState {
    auth: Auth,
    #[cfg(feature = "remote")]
    invitation_issuer: Option<crate::remote_http::InvitationIssuer>,
    #[cfg(feature = "remote")]
    people_removal: Option<super::people_removal::PeopleRemoval>,
    /// Executes the exact host removal claimed during the shared approval finish.
    #[cfg(feature = "remote")]
    host_removal: Option<crate::remote_removal::Removal>,
    /// Begins and finishes the promotions a host's terminal asked for (#795).
    #[cfg(all(feature = "ssh", feature = "remote"))]
    host_promotion: Option<crate::host_promotion_cli::CliPromotions>,
    /// Open QR unlock requests (#609).
    #[cfg(feature = "secrets")]
    unlock: SecretsUnlock,
}

impl HttpState {
    /// Start auth without the full server's machine and account removal services.
    fn standalone(auth: Auth) -> Self {
        Self {
            auth,
            #[cfg(feature = "remote")]
            invitation_issuer: None,
            #[cfg(feature = "remote")]
            people_removal: None,
            #[cfg(feature = "remote")]
            host_removal: None,
            #[cfg(all(feature = "ssh", feature = "remote"))]
            host_promotion: None,
            #[cfg(feature = "secrets")]
            unlock: SecretsUnlock::default(),
        }
    }
}

/// Mount browser auth routes around the shared server state.
fn router_with_state(state: HttpState) -> Router {
    let profiles = super::extension_profiles::router(state.auth.clone());
    let wellknown = Router::new()
        .route("/.well-known/webauthn", axum::routing::get(related_origins))
        .route(
            "/.well-known/infraternal-move",
            axum::routing::get(move_probe),
        )
        .with_state(state.auth.clone());
    // The first-anchor routes read at most 1 KiB, refused before any parsing (#897 FA3). Their
    // static paths take priority over `{action}`, so no larger body reaches them.
    let anchor = Router::new()
        .route("/auth/anchor-start", post(anchor_dispatch))
        .route("/auth/anchor-answer", post(anchor_dispatch))
        .route("/auth/anchor-wait", post(anchor_dispatch))
        .layer(DefaultBodyLimit::max(
            infraternal_sign_in::anchor_request::MAX_BODY_BYTES,
        ));
    Router::new()
        .route("/auth/{action}", post(dispatch))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .merge(anchor)
        .layer(axum::middleware::map_response(no_store))
        .with_state(state)
        .merge(profiles)
        .merge(wellknown)
}

// One typed body per action; unknown fields (including PRF/DEK plaintext) fail closed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Setup {
    token: String,
    name: Option<String>,
    username: Option<String>,
    display_name: Option<String>,
}
/// The body of `login-start`: whose passkey to ask for, and what the tap is for.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    /// The person to sign in; absent for a discoverable sign-in that lets the passkey say.
    #[serde(rename = "user_id")]
    person: Option<String>,
    /// The one per-action change this tap is for (`action_tap`, D336). Absent: a plain sign-in.
    action: Option<super::TapAction>,
    /// Use an old passkey of an open move through Related Origin Requests (D478).
    #[serde(default)]
    previous: bool,
}
/// The new origin to move to (D478).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveStart {
    address: String,
}
/// A reachability answer the owner's browser got from the new address (D478).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveCheck {
    nonce: String,
    proof: String,
}
/// Which address to keep when the move ends (D478 M1).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveEnd {
    keep: super::server_move::Keep,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unlock {
    pending_transaction: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logout {
    pending_transaction: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    ceremony: String,
    proof: Value,
    passkey_wrap: Wrap,
    recovery_wrap: Option<Wrap>,
    recovery_verifier: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    ceremony: String,
    proof: Value,
    device: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    user_id: Option<String>,
    username: Option<String>,
    verifier: String,
}
/// A new recovery wrap and its verifier, replacing the old recovery key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRotation {
    recovery_wrap: Wrap,
    recovery_verifier: String,
}
/// Names one open QR unlock request.
#[cfg(feature = "secrets")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnlockRequest {
    request_id: String,
}
/// The request and the approval digest a phone asks to tap for.
#[cfg(feature = "secrets")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnlockCeremony {
    request_id: String,
    approval_digest: String,
}
/// The phone's approval with the passkey proof of its ceremony.
#[cfg(feature = "secrets")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnlockApproval {
    ceremony: String,
    proof: Value,
    approval: infraternal_plugin_secrets::unlock::qr::QrApproval,
}
/// A request bearing one opaque capability.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}

/// The original key can wait for a change to its exact approval request.
#[cfg(feature = "remote")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalPoll {
    token: String,
    #[serde(default)]
    wait: bool,
}

/// The host a terminal asks to move to the system service (#795).
#[cfg(all(feature = "ssh", feature = "remote"))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostPromoteStart {
    host_id: uuid::Uuid,
}

/// The terminal's next step of an approved move: the request and, for `finish`, the password
/// sealed to the attempt's one-use key (absent for passwordless sudo). Deliberately without
/// Debug, so the sealed bytes cannot be logged by accident (#795).
#[cfg(all(feature = "ssh", feature = "remote"))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostPromoteStep {
    token: String,
    #[serde(default)]
    sealed: Option<String>,
}

/// Passkey proof for the shared ceremony started for one action request.
#[cfg(feature = "remote")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishActionApproval {
    token: String,
    ceremony: String,
    proof: Value,
}

/// Reserve one place. Missing role means Member.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeopleInvite {
    username: String,
    #[serde(default)]
    role: super::people::Role,
}

/// The invite fixes the username and role. Only the display name can change during signup.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeopleRegistration {
    token: String,
    display_name: Option<String>,
}

/// Optional new key-host decision from the same app passkey review.
#[cfg(feature = "credential-proxy")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyGrantApproval {
    /// Pending grant code from the CLI.
    token: String,
    /// Exact choice shown when the tap started.
    host_approval: Option<infraternal_plugin_secrets::proxy_policy::HostApproval>,
    /// The approving device's signature over the exact scope.
    device_approval: Option<infraternal_plugin_secrets::proxy_approval::DeviceApproval>,
}

/// Set a coordinator-owned proxy role assignment by stable mesh ID.
#[cfg(feature = "credential-proxy")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyRole {
    /// The node whose role is changed.
    node: u64,
    /// Whether this node should hold the credential proxy role.
    assigned: bool,
}

/// Identify a roster item by its stable account or reservation ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeopleId {
    id: String,
}

/// Set the new role for the selected person.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeopleRole {
    id: String,
    role: super::people::Role,
}
/// A device-start body: a CLI sign-in, a phone's join, or a host's join with its join-link
/// start fields (`link`, contracts/join-link.md §7 step 1.3).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceStart {
    device: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    /// Requested key lifetime in seconds for a sign-in; the server default applies when
    /// absent (D333). A machine join issues no key and must not send it.
    #[serde(default)]
    lifetime_seconds: Option<i64>,
    #[serde(default)]
    request: Option<super::devices::JoinMachineRequest>,
    /// The join link's offer, identity key and `tag_machine`, for a host (D498 §7 step 1.3).
    #[serde(default)]
    link: Option<infraternal_sign_in::join_link::LinkStart>,
}
/// The approver asks where its join-link request stands.
#[cfg(feature = "remote")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkStatusRequest {
    /// The user code from the link.
    code: String,
}
/// One approval request, named by its code or by its entry in the waiting list.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    /// The user code of an approval link.
    #[serde(default)]
    code: Option<String>,
    /// An entry of the list of waiting devices.
    #[serde(default)]
    request: Option<String>,
}
/// A passkey proof for the approval ceremony started for one request, named as
/// in [`Target`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveJoin {
    /// The user code of an approval link.
    #[serde(default)]
    code: Option<String>,
    /// An entry of the list of waiting devices.
    #[serde(default)]
    request: Option<String>,
    ceremony: String,
    proof: Value,
    /// Mark the approved host as the infraternal agent on this server. Only the server owner may set this
    /// (#901).
    #[serde(default)]
    own_device: bool,
}
/// The one way a body names its request: a code or a list entry, never both or neither.
fn approval_target<'a>(
    code: Option<&'a str>,
    request: Option<&'a str>,
) -> super::Result<ApprovalTarget<'a>> {
    match (code, request) {
        (Some(code), None) => Ok(ApprovalTarget::Link(code)),
        (None, Some(entry)) => Ok(ApprovalTarget::Waiting(entry)),
        _ => Err(Error::Invalid),
    }
}
/// Cursor for one page of the signed-in person's API keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyList {
    after: Option<i64>,
}

/// Review a key or spend a receipt tied to the current session and exact key ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    id: String,
    dry_run: bool,
    review_token: Option<String>,
}

/// The selected session bearer, or `Denied` when there is none.
pub(crate) fn cookie(headers: &HeaderMap) -> super::Result<&str> {
    super::cookies::session(headers)
        .map(|cookie| cookie.token)
        .ok_or(Error::Denied)
}
/// The request's single `Origin` header as text, if it has exactly one.
fn origin_header(headers: &HeaderMap) -> Option<&str> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let first = origins.next()?;
    if origins.next().is_some() {
        return None;
    }
    first.to_str().ok()
}
fn body<T: serde::de::DeserializeOwned>(value: Value) -> super::Result<T> {
    serde_json::from_value(value).map_err(|_| Error::Invalid)
}

/// A signed-in session read as the page sees it: the session, the server's system name, and any
/// passkey the page must make first.
#[derive(Serialize)]
struct AuthenticatedSession {
    #[serde(flatten)]
    session: super::Session,
    hostname: Option<String>,
    /// Set while a move is open and this person has no passkey for the new address yet: the
    /// page must make one before anything else (D478 M2). `{from, to}` name both addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    move_passkey: Option<Value>,
}

/// Add the server's system name, and the M2 requirement, only to authenticated session reads.
async fn authenticated_session(
    auth: &Auth,
    session: super::Session,
) -> super::Result<AuthenticatedSession> {
    let move_passkey = if auth.needs_move_passkey(&session.user_id).await? {
        let addresses = auth.addresses();
        addresses
            .previous
            .as_ref()
            .map(|previous| json!({"from": &*previous.origin, "to": &*addresses.primary}))
    } else {
        None
    };
    Ok(AuthenticatedSession {
        move_passkey,
        session,
        hostname: nix::unistd::gethostname()
            .ok()
            .map(|name| name.to_string_lossy().trim().to_owned())
            .filter(|name| !name.is_empty()),
    })
}

/// The `Set-Cookie` value for a versioned session cookie with its absolute expiry.
fn session_cookie(token: &str, login_sequence: i64, expires: i64) -> super::Result<HeaderValue> {
    let expires_at = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(
            u64::try_from(expires).map_err(|_| Error::Invalid)?,
        ))
        .ok_or(Error::Invalid)?;
    let expires_text = httpdate::fmt_http_date(expires_at);
    let pair = session_cookie_pair(token, login_sequence, expires);
    HeaderValue::from_str(&format!(
        "{pair}; Expires={expires_text}; Secure; HttpOnly; SameSite=Strict; Path=/"
    ))
    .map_err(|_| Error::Invalid)
}

/// The versioned name and bearer both transports present to the server.
fn session_cookie_pair(token: &str, login_sequence: i64, expires: i64) -> String {
    format!("__Host-infraternal-session-{login_sequence}-{expires}={token}")
}
/// A `Set-Cookie` value that deletes the named session cookie in the browser.
fn expired_session_cookie(name: &str) -> super::Result<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{name}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly; SameSite=Strict; Path=/"
    ))
    .map_err(|_| Error::Invalid)
}
/// A success response that sets the session's current versioned cookie.
async fn session_response(auth: &Auth, token: &str, now: i64) -> super::Result<Response> {
    let state = auth.cookie_state(token, now).await?.ok_or(Error::Denied)?;
    let mut response = Json(json!({"ok":true})).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        session_cookie(token, state.login_sequence, state.expires)?,
    );
    Ok(response)
}

/// Refresh only after a successful auth action. Per-login names make a late response harmless:
/// it can restore an older cookie, but the server still selects the newer login sequence.
async fn refresh_session_cookie(
    auth: &Auth,
    action: &str,
    headers: &HeaderMap,
    mut response: Response,
) -> Response {
    if !response.status().is_success() {
        return response;
    }
    if matches!(action, "login-finish" | "logout" | "native-authorize") {
        return response;
    }
    // D478: the start stamps this browser's session with the old address, and the old address's
    // page then reads the move and starts its handoff with that cookie. Here such a session reads
    // as gone, so a refresh would expire the very cookie the handoff carries. Leave it alone; the
    // handoff deletes the session, and the end of the move deletes any left. The redeem's own
    // reply sets the moved sign-in's cookie; a cookie the browser still sent for the new address
    // must not be refreshed or expired beside it.
    if matches!(action, "move-start" | "move-handoff-redeem")
        || auth.addresses().is_previous(origin_header(headers))
    {
        return response;
    }
    if action == "registration-finish" {
        retire_observed(
            &mut response,
            super::cookies::observed_session_names(headers),
        );
        return response;
    }
    let Some(cookie) = super::cookies::session(headers) else {
        return response;
    };
    let Ok(now) = current_time(auth) else {
        return response;
    };
    match auth.cookie_state(cookie.token, now).await {
        Ok(Some(state)) if state.unlocked => {
            let name = format!(
                "__Host-infraternal-session-{}-{}",
                state.login_sequence, state.expires
            );
            if let Ok(value) = session_cookie(cookie.token, state.login_sequence, state.expires) {
                response.headers_mut().append(header::SET_COOKIE, value);
                retire_observed_cookies(
                    &mut response,
                    super::cookies::observed_session_names(headers),
                    &name,
                );
            }
        }
        // While unwrap is pending, keep the previous cookie. A failed confirmation
        // or an expired pending cookie clears only the cookie that was selected.
        Ok(Some(_)) => {}
        // The pending setup account's session is off the primary address until the setup
        // finishes (`setup.rs`); its cookie must survive the setup's own calls.
        Ok(None)
            if matches!(
                auth.setup_cookie_state(cookie.token, now).await,
                Ok(Some(_))
            ) => {}
        Ok(None) => retire_observed(&mut response, vec![cookie.name]),
        Err(error) => {
            tracing::warn!(error = %error, "session cookie deadline refresh failed");
        }
    }
    response
}

/// Expire every observed session cookie name except `keep`, the one this response sets.
fn retire_observed_cookies(response: &mut Response, names: Vec<&str>, keep: &str) {
    for name in names {
        if name == keep {
            continue;
        }
        if let Ok(value) = expired_session_cookie(name) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
}

/// Expire every observed session cookie name.
fn retire_observed(response: &mut Response, names: Vec<&str>) {
    retire_observed_cookies(response, names, "");
}

/// Refresh cookies on the other authenticated HTTP adapters that share the same browser session.
/// Static assets and WebSocket handshakes are excluded; they do not slide an HTTP session row.
pub(crate) async fn refresh_api_cookie(
    State(auth): State<Auth>,
    incoming: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = incoming.uri().path().to_owned();
    if !path.starts_with("/remote/") && !path.starts_with("/v1/") {
        return next.run(incoming).await;
    }
    let headers = incoming.headers().clone();
    let response = next.run(incoming).await;
    refresh_session_cookie(&auth, &path, &headers, response).await
}

/// WebAuthn Related Origin Requests (D478): while a move is open, the old address names the
/// new origin, so a passkey made for the old host can sign in there. Answered directly with
/// 200 and never redirected (browsers refuse redirects here). Outside a move: 404.
async fn related_origins(State(auth): State<Auth>) -> Response {
    let addresses = auth.addresses();
    if addresses.previous.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"origins": [&*addresses.primary]})),
    )
        .into_response()
}

/// The owner's reachability check of a new address (D478): the browser on the current origin
/// fetches this on the new name, and the answer proves it reached this very process. CORS is
/// open only to the current primary origin; the answer reveals nothing but a MAC of the nonce.
async fn move_probe(
    State(auth): State<Auth>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    // The query is exactly `nonce=<32 lowercase hex>`; `probe` checks the nonce itself.
    let nonce = query
        .as_deref()
        .and_then(|query| query.strip_prefix("nonce="));
    let Some(answer) = nonce.and_then(super::server_move::probe) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(origin) = HeaderValue::from_str(&auth.origin()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut response = Json(json!({"proof": answer})).into_response();
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Tell the browser and intermediaries to discard responses that can carry auth state.
/// Mount it with `middleware::map_response` on any router whose answers carry sessions,
/// tickets, keys or leases.
pub(crate) async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The runtime charged this request to a verified browser session before reading its body.
/// Handlers still authorize their own actions against the current session.
#[derive(Clone, Copy)]
pub(crate) struct AdmittedBrowserSession;

/// Run one `/auth/{action}` request and map its errors to HTTP responses, refreshing the cookie.
async fn dispatch(
    State(state): State<HttpState>,
    Path(action): Path<String>,
    headers: HeaderMap,
    source: Option<Extension<crate::runtime::ClientAddress>>,
    session: Option<Extension<AdmittedBrowserSession>>,
    Json(value): Json<Value>,
) -> Response {
    // The first-anchor actions are served only through their exact paths
    // ([`anchor_dispatch`]). Those carry the 1 KiB cap, and the runtime matches them byte for
    // byte to pick their lanes: `anchor-answer` gets the anchor lane and loses its `Cookie`,
    // while `anchor-start` and `anchor-wait` get the signed-in session lane. A percent-encoded
    // spelling such as `/auth/anchor%2Danswer` misses all of that, yet `Path` decodes it back
    // to the same action here. So this route refuses them like any unknown action (#897 FA3
    // review).
    if action.starts_with("anchor-") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid request"})),
        )
            .into_response();
    }
    respond(&state, &action, &headers, source, session.is_some(), value).await
}

/// Run one first-anchor request (`anchor-start`, `anchor-answer`, `anchor-wait`, #897 FA3).
///
/// The router caps these bodies at 1 KiB. A larger body, a body that is not JSON, or a
/// content type other than JSON is `400` here, before any field is read (plan §Refusals).
/// Everything after that is the same path as [`dispatch`].
async fn anchor_dispatch(
    State(state): State<HttpState>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    source: Option<Extension<crate::runtime::ClientAddress>>,
    session: Option<Extension<AdmittedBrowserSession>>,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
    let value = body
        .ok()
        .filter(|_| json)
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let (Some(value), Some(action)) = (value, uri.path().strip_prefix("/auth/")) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid request"})),
        )
            .into_response();
    };
    respond(&state, action, &headers, source, session.is_some(), value).await
}

/// The shared body of [`dispatch`] and [`anchor_dispatch`]: run the action, map its error to a
/// response, and refresh the session cookie.
async fn respond(
    state: &HttpState,
    action: &str,
    headers: &HeaderMap,
    source: Option<Extension<crate::runtime::ClientAddress>>,
    session_admitted: bool,
    value: Value,
) -> Response {
    // The runtime's source admission always attaches the trusted address in
    // production (it refuses /auth/ requests without one). A router mounted
    // without it accounts every caller to one shared source.
    let source = source.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |Extension(address)| {
        address.0
    });
    let result = execute(state, action, headers, source, session_admitted, value).await;
    if result.is_err()
        && matches!(
            action,
            "people-invite"
                | "people-invite-rotate"
                | "people-invite-cancel"
                | "people-role"
                | "people-remove"
                | "people-command-start"
                | "people-command-review"
                | "people-command-approve"
                | "registration-finish"
                | "secrets-unlock-approve-start"
                | "secrets-unlock-approve-finish"
        )
    {
        // Only these fixed action names are logged. Request data stays private.
        tracing::info!(
            auth_action = action,
            outcome = "refused",
            "Account action refused"
        );
    }
    let response = match result {
        Ok(response) => response,
        #[cfg(feature = "secrets")]
        Err(Error::SecretsUnlock(error)) => secrets_unlock::refusal(&error),
        Err(Error::Anchor(refusal)) => anchor_refusal(refusal),
        Err(Error::Throttled) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            Json(json!({"error":"too many requests"})),
        )
            .into_response(),
        Err(Error::Denied | Error::Webauthn) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"authorization failed"})),
        )
            .into_response(),
        Err(Error::FreshRequired) => (
            StatusCode::PRECONDITION_REQUIRED,
            Json(json!({"error":"confirm with your passkey again"})),
        )
            .into_response(),
        Err(Error::SetupClosed) => {
            (StatusCode::NOT_FOUND, Json(json!({"error":"not found"}))).into_response()
        }
        // 409 with its own code: the page says "Setup didn't finish. Run the setup command again
        // at the server's console." (D26 as amended by kayg on 2026-12-12).
        Err(Error::SetupUnfinished) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"setup didn't finish","code":"setup_unfinished"})),
        )
            .into_response(),
        // 409 with its own code: the page drops the seed it made and opens the stored one.
        Err(Error::SignerMismatch) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"this account already has another roster signer","code":"signer_mismatch"})),
        )
            .into_response(),
        Err(Error::Invalid | Error::Json) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid request"})),
        )
            .into_response(),
        Err(Error::PeopleUsernameInvalid) => (
            StatusCode::BAD_REQUEST,
            Json(
                json!({"error":"username is invalid or reserved","code":"people_username_invalid"}),
            ),
        )
            .into_response(),
        Err(Error::PeoplePersonNotFound) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"person not found","code":"people_person_not_found"})),
        )
            .into_response(),
        Err(Error::PeopleInviteNotFound) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invite not found","code":"people_invite_not_found"})),
        )
            .into_response(),
        Err(Error::PeopleOwnerProtected) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"cannot change the owner","code":"people_owner_protected"})),
        )
            .into_response(),
        // 409 with its own sentence: the host is the infraternal agent on your server (#901, Q10).
        Err(Error::ServerAgentProtected) => (
            StatusCode::CONFLICT,
            Json(json!({"error":Error::ServerAgentProtected.to_string(),"code":"server_agent"})),
        )
            .into_response(),
        Err(Error::Conflict) => {
            let mut body = json!({"error":"username already exists"});
            if matches!(action, "people-invite" | "people-command-approve") {
                body["code"] = json!("people_username_taken");
            }
            (StatusCode::CONFLICT, Json(body)).into_response()
        }
        Err(Error::PeopleLastCaAdmin) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"last administrator who can unlock the server","code":"people_last_ca_admin"})),
        ).into_response(),
        Err(Error::PeopleFull) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"all six places are taken","code":"people_full"})),
        )
            .into_response(),
        Err(Error::InviteSignedIn) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"sign out before accepting the invite","code":"invite_signed_in"})),
        )
            .into_response(),
        // 423 Locked: the page tells the approver the join was not approved, and why (#799).
        Err(Error::JoinCaLocked) => (
            StatusCode::LOCKED,
            Json(json!({"error":"host connections are locked","code":"join_ca_locked"})),
        )
            .into_response(),
        Err(Error::RemoteUnavailable) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"enrollment unavailable"})),
        )
            .into_response(),
        Err(Error::ServerHostSilent) => server_host_silent(),
        // 409: the request exists but carries no join link; the page shows how to approve it.
        Err(Error::LinkRequired) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"scan the code on the host's screen to approve","code":"join_link_required"})),
        )
            .into_response(),
        // 409: the answer the host holds went stale; it keeps waiting on link-wait (§7 step 5.3).
        Err(Error::LinkStale) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"the roster moved on; wait for a newer answer","code":"join_link_stale"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"auth unavailable"})),
        )
            .into_response(),
    };
    refresh_session_cookie(&state.auth, action, headers, response).await
}

/// The answer when the roster genesis start waits for the server's own infraternal agent (the
/// K1 gate, #801). It stays a 503 so the owner page keeps retrying as for any outage, and its
/// `server_host_silent` code lets the page say "The server's own device isn't answering yet"
/// instead of an endless "Finishing server setup…".
fn server_host_silent() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(
            json!({"error":"the server's own device isn't answering","code":"server_host_silent"}),
        ),
    )
        .into_response()
}

/// The HTTP answer for a first-anchor refusal: its own status and `{"code": "anchor_..."}`.
/// Too many open requests also says when to try again, like every other `429` here.
fn anchor_refusal(refusal: infraternal_sign_in::anchor_request::AnchorRefusal) -> Response {
    use infraternal_sign_in::anchor_request::{AnchorRefusal, AnchorRefusalBody};
    let status = StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    let body = Json(AnchorRefusalBody { code: refusal });
    if refusal == AnchorRefusal::TooMany {
        return (status, [(header::RETRY_AFTER, "60")], body).into_response();
    }
    (status, body).into_response()
}

/// A `Prefer: wait=10` header asks a join-link read or a first-anchor wait to hold up to
/// 10 seconds for a change, as `device-redeem` does. Nothing else is honoured.
#[cfg(feature = "remote")]
fn wait_preference(headers: &HeaderMap) -> Option<std::time::Duration> {
    headers
        .get("prefer")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(',').any(|value| value.trim() == "wait=10"))
        .then(|| std::time::Duration::from_secs(10))
}

/// Whether this server can sign a machine certificate now: locked only when
/// host connections are configured and their CA is locked (#799). Without the
/// remote component no join is ever approved, so there is nothing to refuse.
fn join_signing(state: &HttpState) -> super::devices::JoinSigning {
    #[cfg(feature = "remote")]
    if state
        .invitation_issuer
        .as_ref()
        .is_some_and(crate::remote_http::InvitationIssuer::ca_locked)
    {
        return super::devices::JoinSigning::Locked;
    }
    #[cfg(not(feature = "remote"))]
    let _ = state;
    super::devices::JoinSigning::Available
}

// Recovery authority needs a new sample after expensive verification and writer-lock waits.
pub(super) fn current_time(auth: &Auth) -> super::Result<i64> {
    #[cfg(test)]
    if let Some(now) = auth.test_http_time() {
        return Ok(now);
    }
    #[cfg(not(test))]
    let _ = auth;

    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Invalid)?
            .as_secs(),
    )
    .map_err(|_| Error::Invalid)
}

/// Keep typed action dispatch together so capability and response rules can be reviewed in one place.
async fn execute(
    state: &HttpState,
    action: &str,
    headers: &HeaderMap,
    source: IpAddr,
    session_admitted: bool,
    value: Value,
) -> super::Result<Response> {
    let auth = &state.auth;
    #[cfg(feature = "remote")]
    let invitation_issuer = state.invitation_issuer.as_ref();
    let now = current_time(auth)?;
    ingress(auth, action, headers, source, now, session_admitted).await?;
    if action == "setup-check" {
        let b: Token = body(value)?;
        auth.setup_check(&b.token, now).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let payload = match action {
        "status" => public_status(auth, origin_header(headers), value).await?,
        "setup-start" => setup_start(auth, value, now).await?,
        "people-list" => {
            let _: Empty = body(value)?;
            let token = cookie(headers)?;
            let roster = auth.people_list(token, now).await?;
            #[cfg(feature = "remote")]
            if state.people_removal.is_some() {
                let mut roster = roster;
                roster["can_remove"] = json!(true);
                return Ok(Json(roster).into_response());
            }
            roster
        }
        #[cfg(feature = "remote")]
        "people-remove" => {
            let b: PeopleId = body(value)?;
            let removal = state
                .people_removal
                .as_ref()
                .ok_or(Error::RemoteUnavailable)?;
            removal.remove(auth, cookie(headers)?, b.id, now).await?
        }
        #[cfg(feature = "remote")]
        "people-command-start" => {
            state
                .people_removal
                .as_ref()
                .ok_or(Error::RemoteUnavailable)?;
            let key = command_bearer(headers)?;
            let challenge = auth
                .action_approvals
                .start_from(
                    auth,
                    key,
                    body(value)?,
                    approval_source(headers, source),
                    now,
                )
                .await?;
            return Ok((StatusCode::PRECONDITION_REQUIRED, Json(challenge)).into_response());
        }
        #[cfg(all(feature = "ssh", feature = "remote"))]
        "host-promote-start" => {
            let b: HostPromoteStart = body(value)?;
            let key = command_bearer(headers)?;
            let challenge = auth
                .action_approvals
                .start_host_promote(auth, key, b.host_id, approval_source(headers, source), now)
                .await?;
            return Ok((StatusCode::PRECONDITION_REQUIRED, Json(challenge)).into_response());
        }
        #[cfg(all(feature = "ssh", feature = "remote"))]
        "host-promote-finish" | "host-promote-status" => {
            let cli = state
                .host_promotion
                .as_ref()
                .ok_or(Error::RemoteUnavailable)?;
            let key = super::hash(command_bearer(headers)?);
            let (person, _) = auth.api_authorize_context(&key, "hosts:write").await?;
            let b: HostPromoteStep = body(value)?;
            // The same bound as the browser's finish: a seal is far smaller.
            if b.sealed.as_ref().is_some_and(|sealed| sealed.len() > 4096) {
                return Err(Error::Invalid);
            }
            let request = super::hash(&b.token);
            let step = if action == "host-promote-finish" {
                cli.finish(&request, &key, &person, b.sealed, now).await
            } else {
                cli.status(&request, &key, &person, now).await
            };
            step.map_err(|refused| match refused {
                crate::host_promotion::Refused::Forbidden => Error::Denied,
                crate::host_promotion::Refused::Busy => Error::Conflict,
                crate::host_promotion::Refused::Unavailable => Error::RemoteUnavailable,
            })?
        }
        #[cfg(feature = "remote")]
        "people-command-result" => {
            let key = command_bearer(headers)?;
            let b: ApprovalPoll = body(value)?;
            if b.wait {
                auth.action_approvals
                    .wait_for_result(
                        auth,
                        key,
                        &b.token,
                        super::people_command::ReceiptScope::People,
                        now,
                    )
                    .await?
            } else {
                auth.action_approvals
                    .result(auth, key, &b.token, now)
                    .await?
            }
        }
        #[cfg(feature = "remote")]
        "action-approval-refuse" => {
            let b: Token = body(value)?;
            auth.action_approvals
                .refuse(auth, cookie(headers)?, &b.token, now)
                .await?;
            json!({"state":"refused"})
        }
        #[cfg(feature = "remote")]
        "action-approval-result" | "admin-window-cli-result" => {
            use super::people_command::ReceiptScope;
            let scope = if action == "admin-window-cli-result" {
                ReceiptScope::AdminWindow
            } else {
                ReceiptScope::Hosts
            };
            let b: ApprovalPoll = body(value)?;
            if scope == ReceiptScope::Hosts && !headers.contains_key(header::AUTHORIZATION) {
                let token = cookie(headers)?;
                if b.wait {
                    auth.action_approvals
                        .wait_for_browser_host_result(auth, token, &b.token, now)
                        .await?
                } else {
                    auth.action_approvals
                        .browser_host_result(auth, token, &b.token, now)
                        .await?
                }
            } else if b.wait {
                let key = command_bearer(headers)?;
                auth.action_approvals
                    .wait_for_result(auth, key, &b.token, scope, now)
                    .await?
            } else {
                let key = command_bearer(headers)?;
                auth.action_approvals
                    .result_scoped(auth, key, &b.token, scope, now)
                    .await?
            }
        }
        #[cfg(feature = "remote")]
        "people-command-review" | "action-approval-review" => {
            let b: Token = body(value)?;
            auth.action_approvals
                .review(auth, cookie(headers)?, &b.token, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "action-approve-start" => {
            let b: Token = body(value)?;
            auth.action_approvals
                .approval_start(auth, cookie(headers)?, &b.token, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "action-approve-finish" => {
            let b: FinishActionApproval = body(value)?;
            let removal = state
                .people_removal
                .as_ref()
                .ok_or(Error::RemoteUnavailable)?;
            auth.action_approvals
                .approval_finish(
                    auth,
                    removal,
                    state.host_removal.as_ref(),
                    #[cfg(all(feature = "ssh", feature = "remote"))]
                    state.host_promotion.as_ref(),
                    cookie(headers)?,
                    &b.token,
                    &b.ceremony,
                    b.proof,
                    now,
                )
                .await?
        }
        #[cfg(feature = "remote")]
        "people-command-approve" => {
            let b: Token = body(value)?;
            let removal = state
                .people_removal
                .as_ref()
                .ok_or(Error::RemoteUnavailable)?;
            auth.action_approvals
                .approve(auth, removal, cookie(headers)?, &b.token, now)
                .await?;
            json!({"ok":true})
        }
        #[cfg(feature = "credential-proxy")]
        "proxy-grant-start" => {
            auth.proxy_grant_start(command_bearer(headers)?, body(value)?, now)
                .await?
        }
        #[cfg(feature = "credential-proxy")]
        "proxy-grant-review" => {
            let request: Token = body(value)?;
            auth.proxy_grant_review(cookie(headers)?, &request.token, now)
                .await?
        }
        #[cfg(feature = "credential-proxy")]
        "proxy-grant-approve" => {
            let request: ProxyGrantApproval = body(value)?;
            auth.proxy_grant_approve(
                cookie(headers)?,
                &request.token,
                request.host_approval,
                request.device_approval,
                now,
            )
            .await?
        }
        #[cfg(feature = "credential-proxy")]
        "proxy-grant-result" => {
            let request: Token = body(value)?;
            auth.proxy_grant_result(command_bearer(headers)?, &request.token, now)
                .await?
        }
        #[cfg(feature = "credential-proxy")]
        "proxy-grant-revoke" => {
            let request: PeopleId = body(value)?;
            let mut receipt = auth
                .proxy_grant_revoke(command_bearer(headers)?, &request.id, now)
                .await?;
            if let (Some(node), Some(generation)) =
                (receipt["node"].as_u64(), receipt["generation"].as_i64())
            {
                receipt["applied"] = json!(
                    infraternal_plugin_secrets::proxy_policy::await_applied(node, generation).await
                );
            }
            receipt
        }
        #[cfg(feature = "credential-proxy")]
        "proxy-set-role" => {
            let request: ProxyRole = body(value)?;
            let mut receipt = auth
                .proxy_set_role(
                    command_bearer(headers)?,
                    request.node,
                    request.assigned,
                    now,
                )
                .await?;
            if !request.assigned {
                let applied = if let Some(generation) = receipt["generation"].as_i64() {
                    infraternal_plugin_secrets::proxy_policy::await_applied(
                        request.node,
                        generation,
                    )
                    .await
                } else {
                    true
                };
                receipt["applied"] = json!(applied);
            }
            receipt
        }
        #[cfg(feature = "secrets")]
        "secrets-unlock-start" => {
            let b: infraternal_plugin_secrets::unlock::qr::QrStart = body(value)?;
            state
                .unlock
                .start(auth, cookie(headers)?, &b, source, now)
                .await?
        }
        #[cfg(feature = "secrets")]
        "secrets-unlock-read" => {
            let b: UnlockRequest = body(value)?;
            state
                .unlock
                .read(auth, cookie(headers)?, &b.request_id, now)
                .await?
        }
        #[cfg(feature = "secrets")]
        "secrets-unlock-refuse" => {
            let b: UnlockRequest = body(value)?;
            state
                .unlock
                .refuse(auth, cookie(headers)?, &b.request_id, now)
                .await?
        }
        #[cfg(feature = "secrets")]
        "secrets-unlock-approve-start" => {
            let b: UnlockCeremony = body(value)?;
            state
                .unlock
                .approve_start(
                    auth,
                    cookie(headers)?,
                    &b.request_id,
                    &b.approval_digest,
                    now,
                )
                .await?
        }
        #[cfg(feature = "secrets")]
        "secrets-unlock-approve-finish" => {
            let b: UnlockApproval = body(value)?;
            state
                .unlock
                .approve_finish(
                    auth,
                    cookie(headers)?,
                    &b.ceremony,
                    b.proof,
                    b.approval,
                    now,
                )
                .await?
        }
        #[cfg(feature = "secrets")]
        "secrets-unlock-wait" => {
            let b: UnlockRequest = body(value)?;
            state
                .unlock
                .wait(auth, cookie(headers)?, &b.request_id)
                .await?
        }
        // The first-anchor relay (#897 FA3). The tab starts and waits with its session; an
        // approver answers with its bearer key alone, never a cookie (D501).
        #[cfg(feature = "remote")]
        "anchor-start" => {
            let _: infraternal_sign_in::anchor_request::AnchorStartRequest = body(value)?;
            serde_json::to_value(auth.anchor_start(cookie(headers)?, now).await?)?
        }
        #[cfg(feature = "remote")]
        "anchor-answer" => {
            let bearer = command_bearer(headers)?;
            let b: infraternal_sign_in::anchor_request::AnchorAnswerRequest = body(value)?;
            auth.anchor_answer(bearer, &b).await?;
            serde_json::to_value(infraternal_sign_in::anchor_request::AnchorAnswerResponse {
                ok: true,
            })?
        }
        #[cfg(feature = "remote")]
        "anchor-wait" => {
            let b: infraternal_sign_in::anchor_request::AnchorWaitRequest = body(value)?;
            serde_json::to_value(
                auth.anchor_wait(cookie(headers)?, &b.code, wait_preference(headers))
                    .await?,
            )?
        }
        // Without host connections there is no roster keeper to check a record against.
        #[cfg(not(feature = "remote"))]
        "anchor-start" | "anchor-answer" | "anchor-wait" => {
            return Err(Error::Anchor(
                infraternal_sign_in::anchor_request::AnchorRefusal::Unavailable,
            ));
        }
        "people-invite" => {
            let b: PeopleInvite = body(value)?;
            serde_json::to_value(
                auth.create_people_invite(cookie(headers)?, &b.username, b.role, now)
                    .await?,
            )?
        }
        "people-invite-rotate" => {
            let b: PeopleId = body(value)?;
            serde_json::to_value(
                auth.rotate_people_invite(cookie(headers)?, b.id, now)
                    .await?,
            )?
        }
        "people-invite-cancel" => {
            let b: PeopleId = body(value)?;
            auth.cancel_people_invite(cookie(headers)?, b.id, now)
                .await?;
            json!({"ok":true})
        }
        "people-role" => {
            let b: PeopleRole = body(value)?;
            auth.set_person_role(cookie(headers)?, b.id, b.role, now)
                .await?;
            json!({"ok":true})
        }
        "people-invite-preview" => {
            require_signed_out(auth, headers, now).await?;
            let b: Token = body(value)?;
            serde_json::to_value(auth.people_invite_preview(&b.token, now).await?)?
        }
        "people-invite-start" => {
            require_signed_out(auth, headers, now).await?;
            let b: PeopleRegistration = body(value)?;
            auth.people_invite_start(&b.token, b.display_name.as_deref(), now)
                .await?
        }
        "registration-finish" => {
            let b: Register = body(value)?;
            auth.require_ceremony_binding(&b.ceremony, headers).await?;
            if auth.invite_ceremony(&b.ceremony).await {
                require_signed_out(auth, headers, now).await?;
            }
            let token = auth
                .registration_finish_clock(
                    &b.ceremony,
                    b.proof,
                    b.passkey_wrap,
                    b.recovery_wrap,
                    b.recovery_verifier,
                    || current_time(auth),
                )
                .await?;
            // A setup registration's session belongs to the pending setup account and is not on
            // the primary address until the setup finishes (`setup.rs`), so its cookie comes from
            // that row. `setup_expires_in` (seconds) bounds the owner page's genesis retries.
            if let Some(state) = auth.setup_cookie_state(&token, now).await? {
                let left = auth.setup_token_left(now).await?;
                let mut response = Json(json!({
                    "ok": true,
                    "setup_pending": true,
                    "setup_expires_in": left,
                }))
                .into_response();
                response.headers_mut().append(
                    header::SET_COOKIE,
                    session_cookie(&token, state.login_sequence, state.expires)?,
                );
                return Ok(response);
            }
            return session_response(auth, &token, now).await;
        }
        // Tests only, never in a server: finish the caller's pending setup without a roster
        // genesis, so HTTP tests of everything after setup start from an owner (`setup.rs`).
        #[cfg(test)]
        "test-finish-setup" => {
            let _: Empty = body(value)?;
            let caller = auth.setup_caller(cookie(headers)?, now).await?;
            if !caller.pending {
                return Err(Error::Denied);
            }
            auth.finish_setup_for_test(&caller.user_id, now).await?;
            json!({"ok": true})
        }
        "login-start" => login_start(auth, headers, source, value, now).await?,
        "login-finish" => {
            let b: Login = body(value)?;
            auth.require_ceremony_binding(&b.ceremony, headers).await?;
            let token = auth
                .pending_login_finish(&b.ceremony, b.proof, &b.device, now)
                .await?;
            let mut response = session_response(auth, &token, now).await?;
            *response.body_mut() = axum::body::Body::from(serde_json::to_vec(&json!({
                "ok": true, "pending_transaction": super::sessions::pending_transaction(&token)
            }))?);
            return Ok(response);
        }
        "add-start" => auth.add_start(cookie(headers)?, now).await?,
        // "Move to a new address" (D478, #784). `ingress` admitted the previous origin only
        // for `move-status` and `move-handoff-start`; every other move action is primary-only.
        "move-status" => {
            let _: Empty = body(value)?;
            auth.move_status(origin_header(headers)).await?
        }
        "move-start" => {
            let b: MoveStart = body(value)?;
            auth.move_start(cookie(headers)?, &b.address, now).await?
        }
        "move-check" => {
            let b: MoveCheck = body(value)?;
            if !auth.session(cookie(headers)?, now).await?.owner {
                return Err(Error::Denied);
            }
            let expected = super::server_move::probe(&b.nonce).ok_or(Error::Invalid)?;
            // Lengths first: the constant-time compare requires equal lengths.
            json!({"same_server": expected.len() == b.proof.len()
                && openssl::memcmp::eq(expected.as_bytes(), b.proof.as_bytes())})
        }
        "move-roster" => {
            let _: Empty = body(value)?;
            auth.move_roster(cookie(headers)?, now).await?
        }
        "move-end" => {
            let b: MoveEnd = body(value)?;
            auth.move_end(cookie(headers)?, b.keep, now).await?
        }
        "move-handoff-start" => {
            let _: Empty = body(value)?;
            if !auth.addresses().is_previous(origin_header(headers)) {
                return Err(Error::Denied);
            }
            auth.move_handoff_start(cookie(headers)?, now).await?
        }
        "move-handoff-redeem" => {
            let b: Token = body(value)?;
            let token = auth.move_handoff_redeem(&b.token, now).await?;
            return session_response(auth, &token, now).await;
        }
        "account-summary" => {
            let _: Empty = body(value)?;
            auth.account_summary(cookie(headers)?, now).await?
        }
        "wraps" => auth.wraps(cookie(headers)?, now).await?,
        "roster" => {
            auth.roster_page(cookie(headers)?, body(value)?, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "roster-genesis-start" => {
            let _: Empty = body(value)?;
            auth.roster_genesis_start(cookie(headers)?, now).await?
        }
        #[cfg(feature = "remote")]
        "roster-genesis-finish" => {
            auth.roster_genesis_finish(cookie(headers)?, body(value)?, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "roster-joined" => {
            let _: Empty = body(value)?;
            let session = auth.session(cookie(headers)?, now).await?;
            if !session.people_admin {
                return Err(Error::Denied);
            }
            let mut tx = auth.pool.begin().await?;
            let joined = super::roster_joined::unread(&mut tx, &session.user_id, now).await?;
            tx.commit().await?;
            json!({ "joined": joined })
        }
        #[cfg(feature = "remote")]
        "roster-joined-dismiss" => {
            let target: super::roster_joined::DismissJoined = body(value)?;
            let session = auth.session(cookie(headers)?, now).await?;
            if !session.people_admin {
                return Err(Error::Denied);
            }
            let mut tx = infraternal_plugin_api::storage::begin_immediate(&auth.pool).await?;
            super::require_live_session_tx(
                &mut tx,
                &super::hash(cookie(headers)?),
                &session.user_id,
                now,
            )
            .await?;
            let changed =
                super::roster_joined::dismiss(&mut tx, &session.user_id, &target, now).await?;
            tx.commit().await?;
            json!({ "dismissed": changed })
        }
        #[cfg(feature = "remote")]
        "roster-signer-save" => {
            auth.save_roster_signer(cookie(headers)?, body(value)?, now)
                .await?
        }
        "roster-anchor-save" => {
            auth.save_roster_anchor(cookie(headers)?, body(value)?, now)
                .await?;
            json!({"ok":true})
        }
        "unlock-session" => {
            let request: Unlock = body(value)?;
            let token = cookie(headers)?;
            super::sessions::require_pending_transaction(token, &request.pending_transaction)?;
            return Ok(Json(
                authenticated_session(auth, auth.unlock_session(token, now).await?).await?,
            )
            .into_response());
        }
        "unlock-finish" => {
            let b: Unlock = body(value)?;
            auth.unlock_finish(cookie(headers)?, &b.pending_transaction, now)
                .await?;
            // Cookie refresh only retires names observed in this request. A later
            // login uses a distinct name, so a delayed finish cannot clear it.
            return Ok(Json(json!({"ok":true})).into_response());
        }
        "native-authorize" => {
            let code = auth
                .native_authorize(cookie(headers)?, body(value)?, now)
                .await?;
            json!({"code": code.as_str()})
        }
        "native-redeem" => {
            let token = auth.native_redeem(body(value)?, now).await?;
            let state = auth.cookie_state(&token, now).await?.ok_or(Error::Denied)?;
            json!({"cookie": session_cookie_pair(&token, state.login_sequence, state.expires)})
        }
        "native-sessions" => {
            json!(
                auth.native_sessions(cookie(headers)?, body(value)?, now)
                    .await?
            )
        }
        "native-revoke" => {
            auth.native_revoke(cookie(headers)?, body(value)?, now)
                .await?;
            json!({"ok": true})
        }
        "session" => {
            return Ok(Json(
                authenticated_session(auth, auth.session(cookie(headers)?, now).await?).await?,
            )
            .into_response());
        }
        "recovery-start" | "recovery-resume" => {
            let b: Recovery = body(value)?;
            super::crypto::valid_secret(&b.verifier)?;
            let credential = super::recovery::RecoveryCredential::Verifier(b.verifier);
            let user = match (b.user_id, b.username) {
                (Some(user), None) => user,
                (None, Some(username)) => {
                    sqlx::query_scalar::<_, String>("SELECT id FROM users WHERE username=?")
                        .bind(username)
                        .fetch_optional(&auth.pool)
                        .await?
                        .unwrap_or_default()
                }
                _ => return Err(Error::Invalid),
            };
            let (token, ready, delay) = auth
                .recovery_start_clock(
                    &user,
                    credential,
                    cookie(headers).ok(),
                    || current_time(auth),
                    action != "recovery-start",
                )
                .await?;
            json!({"token":token,"delay_seconds":delay,"ready_at":ready})
        }
        "recovery-rotate" => {
            let b: RecoveryRotation = body(value)?;
            let user = headers
                .get("x-infraternal-user")
                .and_then(|value| value.to_str().ok())
                .ok_or(Error::Denied)?;
            auth.recovery_rotate_clock(
                cookie(headers)?,
                user,
                b.recovery_wrap,
                b.recovery_verifier,
                || current_time(auth),
            )
            .await?;
            json!({"ok":true})
        }
        "recovery-status" => {
            let b: Token = body(value)?;
            auth.recovery_status(&b.token, now).await?
        }
        "recovery-ready" => {
            let b: Token = body(value)?;
            auth.recovery_ready(&b.token, now).await?
        }
        "recovery-cancel" => {
            auth.recovery_cancel(cookie(headers)?, now).await?;
            json!({"ok":true})
        }
        "device-start" => {
            let b: DeviceStart = body(value)?;
            match (
                b.kind.as_deref(),
                b.scopes,
                b.request,
                b.lifetime_seconds,
                b.link,
            ) {
                (None | Some("sign_in"), Some(scopes), None, lifetime, None) => {
                    auth.device_start_for(&b.device, scopes, lifetime, source, now)
                        .await?
                }
                (Some("join_machine"), None, Some(request), None, link) => {
                    auth.device_join_start(&b.device, request, link.as_ref(), source, now)
                        .await?
                }
                _ => return Err(Error::Invalid),
            }
        }
        "device-inspect" => {
            let b: Target = body(value)?;
            let target = approval_target(b.code.as_deref(), b.request.as_deref())?;
            auth.device_inspect(cookie(headers)?, target, now).await?
        }
        "device-waiting" => {
            let _: Empty = body(value)?;
            auth.device_waiting(cookie(headers)?, now).await?
        }
        // Every approval (CLI sign-in, machine join) is a passkey ceremony bound to its code.
        "device-approve-start" => {
            let b: Target = body(value)?;
            let target = approval_target(b.code.as_deref(), b.request.as_deref())?;
            auth.device_approve_start_with(cookie(headers)?, target, join_signing(state), now)
                .await?
        }
        "device-approve-finish" => {
            let b: ApproveJoin = body(value)?;
            let target = approval_target(b.code.as_deref(), b.request.as_deref())?;
            auth.device_approve_finish_with(
                cookie(headers)?,
                target,
                &b.ceremony,
                b.proof,
                super::devices::ApproveTap {
                    signing: join_signing(state),
                    own_device: b.own_device,
                },
                now,
            )
            .await?;
            json!({"ok":true})
        }
        // The join link (D498 §7). The approver sends its answer and reads its status
        // with its session; the host waits, fetches the checkpoint and sends its proof with
        // its poll token, like `device-redeem`.
        #[cfg(feature = "remote")]
        "link-propose" => {
            let b: super::join_link::LinkPropose = body(value)?;
            auth.link_propose(cookie(headers)?, b, now).await?
        }
        #[cfg(feature = "remote")]
        "link-status" => {
            let b: LinkStatusRequest = body(value)?;
            auth.link_status(cookie(headers)?, &b.code, now, wait_preference(headers))
                .await?
        }
        #[cfg(feature = "remote")]
        "link-wait" => {
            let b: infraternal_sign_in::join_link::LinkWaitRequest = body(value)?;
            serde_json::to_value(
                auth.link_wait(&b.token, b.after, now, wait_preference(headers))
                    .await?,
            )?
        }
        #[cfg(feature = "remote")]
        "link-checkpoint" => {
            use base64::Engine as _;
            let b: infraternal_sign_in::join_link::LinkCheckpointRequest = body(value)?;
            serde_json::to_value(infraternal_sign_in::join_link::LinkCheckpoint {
                checkpoint: super::B64.encode(auth.link_checkpoint(&b.token, &b.pin, now).await?),
            })?
        }
        #[cfg(feature = "remote")]
        "link-subject" => {
            let b: infraternal_sign_in::join_link::LinkSubjectRequest = body(value)?;
            serde_json::to_value(
                auth.link_subject(&b.token, b.seq, &b.subject_sig, now)
                    .await?,
            )?
        }
        "device-redeem" => {
            let b: Token = body(value)?;
            #[cfg(feature = "remote")]
            let preference = headers
                .get("prefer")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            #[cfg(feature = "remote")]
            if preference.split(',').any(|value| value.trim() == "wait=10") {
                auth.wait_for_device_join(&b.token, now, std::time::Duration::from_secs(10))
                    .await?;
                // Approval, session validity and receipt lifetime are all checked at wake.
                return redeem_machine_join(
                    auth,
                    invitation_issuer,
                    &b.token,
                    current_time(auth)?,
                    preference,
                )
                .await;
            }
            #[cfg(feature = "remote")]
            if auth.device_join_approved(&b.token, now).await? {
                return redeem_machine_join(auth, invitation_issuer, &b.token, now, preference)
                    .await;
            }
            serde_json::to_value(infraternal_sign_in::DeviceRedeemResponse {
                api_key: zeroize::Zeroizing::new(auth.device_redeem(&b.token, now).await?),
            })?
        }
        #[cfg(feature = "remote")]
        "admin-window-cli-read" => {
            let _: Empty = body(value)?;
            auth.cli_admin_window(
                command_bearer(headers)?,
                approval_source(headers, source).surface,
            )
            .await?
        }
        #[cfg(feature = "remote")]
        "admin-window-cli-update" => {
            let settings: super::security_settings::WindowDuration = body(value)?;
            let event = auth
                .action_approvals
                .start_admin_window(
                    auth,
                    command_bearer(headers)?,
                    settings.admin_window_minutes,
                    approval_source(headers, source),
                    now,
                )
                .await?;
            return Ok((StatusCode::PRECONDITION_REQUIRED, Json(event)).into_response());
        }
        "push-status" => {
            let _: Empty = body(value)?;
            auth.push_status(cookie(headers)?, now).await?
        }
        "push-subscribe" => {
            let b: crate::push::NewSubscription = body(value)?;
            auth.push_subscribe(cookie(headers)?, b, now).await?
        }
        "push-unsubscribe" => {
            let _: Empty = body(value)?;
            auth.push_unsubscribe(cookie(headers)?, now).await?
        }
        "push-preferences" => {
            let b: crate::push::PreferencesUpdate = body(value)?;
            auth.push_preferences_update(cookie(headers)?, b, now)
                .await?
        }
        "push-open" => {
            let b: super::push_settings::PushOpen = body(value)?;
            auth.push_open(cookie(headers)?, &b, now).await?
        }
        "security-settings" => {
            let _: Empty = body(value)?;
            auth.security_settings(cookie(headers)?, now).await?
        }
        "security-settings-update" => {
            let b: super::security_settings::SecuritySettings = body(value)?;
            auth.update_security_settings(cookie(headers)?, b, now)
                .await?
        }
        "api-list" => {
            let request: KeyList = body(value)?;
            auth.api_list_page(cookie(headers)?, request.after, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "api-join-review" => {
            auth.review_join_key(cookie(headers)?, body(value)?, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "api-join-create" => {
            auth.create_join_key(cookie(headers)?, body(value)?, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "api-join-revoke" => {
            auth.revoke_join_key(cookie(headers)?, body(value)?, now)
                .await?
        }
        #[cfg(feature = "remote")]
        "api-join-inbox" => {
            let _: Empty = body(value)?;
            let session = auth.session(cookie(headers)?, now).await?;
            if !session.owner {
                return Err(Error::Denied);
            }
            auth.replay_setup_claims().await?;
            let mut tx = auth.pool.begin().await?;
            let items = super::join_key_inbox::unread(&mut tx, &session.user_id, now).await?;
            let removals =
                super::join_key_inbox::unread_removals(&mut tx, &session.user_id).await?;
            tx.commit().await?;
            json!({"items": items, "removals": removals})
        }
        #[cfg(feature = "remote")]
        "api-join-dismiss" => {
            let target: super::join_key_inbox::Dismiss = body(value)?;
            let session = auth.session(cookie(headers)?, now).await?;
            if !session.owner {
                return Err(Error::Denied);
            }
            let mut tx = infraternal_plugin_api::storage::begin_immediate(&auth.pool).await?;
            super::require_live_session_tx(
                &mut tx,
                &super::hash(cookie(headers)?),
                &session.user_id,
                now,
            )
            .await?;
            let changed = super::join_key_inbox::dismiss(
                &mut tx,
                &session.user_id,
                &target.key_id,
                target.batch,
                now,
            )
            .await?;
            auth.commit_join_key_inbox(tx, changed).await?;
            json!({"dismissed": changed})
        }
        #[cfg(feature = "remote")]
        "api-join-removal-dismiss" => {
            let target: super::join_key_inbox::DismissRemoval = body(value)?;
            let session = auth.session(cookie(headers)?, now).await?;
            if !session.owner {
                return Err(Error::Denied);
            }
            let mut tx = infraternal_plugin_api::storage::begin_immediate(&auth.pool).await?;
            super::require_live_session_tx(
                &mut tx,
                &super::hash(cookie(headers)?),
                &session.user_id,
                now,
            )
            .await?;
            let changed = super::join_key_inbox::dismiss_removal(
                &mut tx,
                &session.user_id,
                target.generation,
                now,
            )
            .await?;
            auth.commit_join_key_inbox(tx, changed).await?;
            json!({"dismissed": changed})
        }
        #[cfg(feature = "remote")]
        "machine-join" => {
            if source.is_unspecified() {
                return Err(Error::RemoteUnavailable);
            }
            return Ok(
                match auth
                    .join_with_api_key(command_bearer(headers)?, body(value)?, source)
                    .await
                {
                    Ok(receipt) => Json(receipt).into_response(),
                    Err(refusal) => refusal.into_response(),
                },
            );
        }
        "api-revoke" => {
            let b: Revoke = body(value)?;
            let result = auth
                .api_revoke(
                    cookie(headers)?,
                    &b.id,
                    b.dry_run,
                    b.review_token.as_deref(),
                    now,
                )
                .await?;
            let Some(result) = result else {
                return Ok(StatusCode::NOT_FOUND.into_response());
            };
            result
        }
        "logout" => {
            let b: Logout = body(value)?;
            if let Some(transaction) = b.pending_transaction {
                let pending = super::cookies::session(headers).ok_or(Error::Denied)?;
                auth.logout_pending(pending.token, &transaction).await?;
                let mut response = Json(json!({"ok":true})).into_response();
                response
                    .headers_mut()
                    .append(header::SET_COOKIE, expired_session_cookie(pending.name)?);
                return Ok(response);
            }
            // The browser may hold several login generations while old requests
            // are still in flight. Revoke every valid presented capability of the
            // signed-in account so those replies cannot refresh an older session
            // after logout; another account's cookie in the same browser is left alone.
            // More bearers than a browser can hold is not a real logout; refuse it
            // before any database work (see `MAX_LOGOUT_SESSIONS`).
            let tokens = super::cookies::session_tokens(headers).ok_or(Error::Invalid)?;
            if tokens.is_empty() {
                return Err(Error::Denied);
            }
            let selected = super::cookies::session(headers).map(|cookie| cookie.token);
            let extension_profile_ids = auth.logout_presented(selected, &tokens).await?;
            let mut response =
                Json(json!({"ok":true, "extension_profile_ids": extension_profile_ids}))
                    .into_response();
            retire_observed(
                &mut response,
                super::cookies::observed_session_names(headers),
            );
            return Ok(response);
        }
        _ => return Err(Error::Invalid),
    };
    ceremony_response(auth, action, headers, payload).await
}

/// Attach browser transaction state only to successful ceremony starts.
async fn ceremony_response(
    auth: &Auth,
    action: &str,
    headers: &HeaderMap,
    payload: Value,
) -> super::Result<Response> {
    let binding = if matches!(
        action,
        "setup-start" | "people-invite-start" | "login-start" | "add-start" | "recovery-ready"
    ) {
        Some(
            auth.bind_ceremony(payload["ceremony"].as_str().ok_or(Error::Invalid)?, headers)
                .await?,
        )
    } else {
        None
    };
    let mut response = Json(payload).into_response();
    if let Some(binding) = binding {
        response.headers_mut().insert(header::SET_COOKIE, binding);
    }
    Ok(response)
}

/// Treat a valid pending sign-in as signed in too, even before the tab unwraps its key.
async fn require_signed_out(auth: &Auth, headers: &HeaderMap, now: i64) -> super::Result<()> {
    if let Ok(token) = cookie(headers)
        && auth.cookie_state(token, now).await?.is_some()
    {
        return Err(Error::InviteSignedIn);
    }
    Ok(())
}

/// Bind the trusted IP and the reported adapter to the one shared approval review.
#[cfg(feature = "remote")]
fn approval_source(headers: &HeaderMap, source: IpAddr) -> super::people_command::ApprovalSource {
    super::people_command::ApprovalSource {
        address: (!source.is_unspecified()).then_some(source),
        surface: infraternal_plugin_api::authority::Surface::reported(
            headers
                .get(infraternal_plugin_api::authority::SURFACE_HEADER)
                .and_then(|value| value.to_str().ok()),
        ),
    }
}

/// CLI request and receipt endpoints accept bearer authority alone.
#[cfg(any(feature = "remote", feature = "credential-proxy"))]
fn command_bearer(headers: &HeaderMap) -> super::Result<&str> {
    if headers.contains_key(header::COOKIE) {
        return Err(Error::Denied);
    }
    crate::api_actions::bearer_token(headers).ok_or(Error::Denied)
}

/// The identified path is an authenticated fresh tap, never a public directory.
async fn login_start(
    auth: &Auth,
    headers: &HeaderMap,
    source: IpAddr,
    value: Value,
    now: i64,
) -> super::Result<Value> {
    let b: User = body(value)?;
    let action = b.action.as_ref();
    match b.person {
        Some(user) => {
            if auth.session(cookie(headers)?, now).await?.user_id != user {
                return Err(Error::Denied);
            }
            auth.login_start_at(&user, action, b.previous, now).await
        }
        None => {
            auth.discoverable_login_start_at(now, Some(source), action, b.previous)
                .await
        }
    }
}

/// Accept the legacy label form or the additive username/display-name form.
async fn setup_start(auth: &Auth, value: Value, now: i64) -> super::Result<Value> {
    let b: Setup = body(value)?;
    match (b.name, b.username, b.display_name) {
        (Some(name), None, None) => auth.setup_start(&b.token, &name, now).await,
        (None, Some(username), display_name) => {
            auth.setup_start_with_identity(&b.token, &username, display_name.as_deref(), now)
                .await
        }
        _ => Err(Error::Invalid),
    }
}

/// Read current approval and issue the same exact-key receipt for either redeem path.
#[cfg(feature = "remote")]
async fn redeem_machine_join(
    auth: &Auth,
    issuer: Option<&crate::remote_http::InvitationIssuer>,
    token: &str,
    now: i64,
    preference: &str,
) -> super::Result<Response> {
    let approval = auth.approved_device_join(token, now).await?;
    let Some(issuer) = issuer else {
        tracing::warn!(
            event = "remote_join_refused",
            host_id = %approval.request.host_id,
            reason = crate::remote_http::JoinRefusalReason::RemoteUnavailable.as_str(),
            check = "invitation_issuer_configured",
            "Host join refused"
        );
        return Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            [(
                crate::remote_http::JOIN_REASON_HEADER,
                crate::remote_http::JoinRefusalReason::RemoteUnavailable.as_str(),
            )],
            Json(json!({"error":"enrollment unavailable"})),
        )
            .into_response());
    };
    // The old host's owner is the person who approved this join with a passkey.
    // The hint grants no deletion authority on the server and no host details.
    let allow_retirement = if approval.request.mode == "system"
        && let Some((host, uid, digest)) = retirement_hint(preference)
    {
        issuer
            .store()
            .retired_bootstrap_matches(&approval.user_id, host, uid, &digest)
            .await
            .unwrap_or(false)
    } else {
        false
    };
    let invitation = match issuer
        .issue_approved_machine_join(token, approval, now)
        .await
    {
        Ok(invitation) => invitation,
        Err((status, reason)) => {
            let (http_status, message) = match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    (StatusCode::UNAUTHORIZED, "authorization failed")
                }
                StatusCode::BAD_REQUEST => (StatusCode::BAD_REQUEST, "invalid request"),
                _ => (StatusCode::SERVICE_UNAVAILABLE, "enrollment unavailable"),
            };
            return Ok((
                http_status,
                [(crate::remote_http::JOIN_REASON_HEADER, reason.as_str())],
                Json(json!({"error": message})),
            )
                .into_response());
        }
    };
    // The host has its certificate: its join-link relay, if it joined by link, keeps only the
    // outcome for the approver's next read.
    auth.link_forget(token, now).await;
    let mut response = Json(invitation).into_response();
    if allow_retirement {
        response.headers_mut().insert(
            "infraternal-retired-install",
            HeaderValue::from_static("yes"),
        );
    }
    Ok(response)
}

/// Decode the optional old user install hint from a machine approval poll.
#[cfg(feature = "remote")]
fn retirement_hint(preference: &str) -> Option<(uuid::Uuid, u32, [u8; 32])> {
    use base64::Engine;

    let mut values = preference.split(',').filter_map(|field| {
        field
            .trim()
            .strip_prefix("old-install=\"")?
            .strip_suffix('"')
    });
    let mut fields = values.next()?.split('/');
    let (Some(host), Some(uid), Some(digest), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    if values.next().is_some() || host.len() != 32 || digest.len() != 43 {
        return None;
    }
    let uid = uid.parse::<u32>().ok().filter(|uid| *uid != 0)?;
    let host = uuid::Uuid::parse_str(host).ok()?;
    let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(digest)
        .ok()?
        .try_into()
        .ok()?;
    Some((host, uid, digest))
}

/// Check the pinned browser Origin and apply the enclosing-network budget to public requests.
async fn ingress(
    auth: &Auth,
    action: &str,
    headers: &HeaderMap,
    source: IpAddr,
    now: i64,
    session_admitted: bool,
) -> super::Result<()> {
    // A browser receipt uses the original session and the installed Origin check.
    let scoped_receipt =
        action == "action-approval-result" && headers.contains_key(header::AUTHORIZATION);
    // Who may reach this action from where: bearer and CLI actions check their own origin,
    // everything else needs the primary origin, with two exceptions for a move (D478).
    let admitted = scoped_receipt
        || matches!(
            action,
            "device-start"
                | "device-redeem"
                | "machine-join"
                | "link-wait"
                | "link-checkpoint"
                | "link-subject"
                // An approver's bearer call: the command line sends no browser `Origin`.
                | "anchor-answer"
                | "people-command-start"
                | "people-command-result"
                | "proxy-grant-start"
                | "proxy-grant-result"
                | "proxy-grant-revoke"
                | "proxy-set-role"
                | "admin-window-cli-read"
                | "admin-window-cli-update"
                | "admin-window-cli-result"
                | "host-promote-start"
                | "host-promote-finish"
                | "host-promote-status"
        )
        || auth.is_origin(origin_header(headers))
        // The two public reads change nothing and use no cookie. They also answer the old
        // address after a move ended, so a late visitor learns where the server went (D478).
        || matches!(action, "status" | "move-status")
        // During a move the old origin may also start its browser's handoff.
        || (action == "move-handoff-start" && auth.addresses().is_previous(origin_header(headers)));
    if !admitted {
        return Err(Error::Denied);
    }
    // Revocation remains available when public request capacity is exhausted.
    if action == "logout" || session_admitted {
        return Ok(());
    }
    // Public device-code requests share no process-wide bucket: any caller could
    // spend it and refuse every other `up` and sign-in (#263, J122 P2). They are
    // limited per source network by the runtime's source admission, and the
    // state they create is bounded by the pending-approval caps instead.
    if matches!(
        action,
        "device-start"
            | "device-redeem"
            | "machine-join"
            | "link-wait"
            | "link-checkpoint"
            | "link-subject"
            // Charged to its own runtime source lane before the body is read (#897 FA3).
            | "anchor-answer"
    ) {
        return Ok(());
    }
    // Browser actions are budgeted per enclosing network (IPv6 /48, IPv4
    // /24), so callers from a few networks can spend only their own share and
    // never refuse a sign-in from anywhere else (#263, J145 P2-1). There is
    // no process-wide counter: any such ceiling is the same lockout at N
    // networks, and distributed floods are the reverse proxy's job (#76913).
    // IP/proxy headers are never trusted here; `source` is the runtime's.
    if crate::runtime::admit_temporal_request(
        &mut auth.ingress.lock().await.networks,
        crate::runtime::browser_network(source),
        now,
        BROWSER_PER_MINUTE,
    )
    .is_ok()
    {
        return Ok(());
    }
    // The standalone adapter has no runtime session admission. Keep its
    // existing reserve for a live caller whose enclosing network is spent.
    let token = cookie(headers).map_err(|_| Error::Throttled)?;
    let user = auth
        .session(token, now)
        .await
        .map_err(|_| Error::Throttled)?
        .user_id;
    crate::runtime::admit_temporal_request(
        &mut auth.ingress.lock().await.people,
        user,
        now,
        BROWSER_PER_MINUTE,
    )
    .map_err(|_| Error::Throttled)
}

/// Browser requests per minute for each enclosing network and its signed-in reserve.
const BROWSER_PER_MINUTE: u8 = 120;

/// Browser admission keyed by enclosing network, plus the standalone adapter's live-user reserve.
#[derive(Default)]
pub(super) struct Ingress {
    networks: std::collections::HashMap<IpAddr, crate::runtime::SourceBucket>,
    people: std::collections::HashMap<String, crate::runtime::SourceBucket>,
}

#[cfg(test)]
impl Ingress {
    /// Forget every budget, so a test that walks every action is not throttled part way.
    pub(super) fn clear_for_test(&mut self) {
        self.networks.clear();
        self.people.clear();
    }
}

/// Keep the unauthenticated response limited to first-run state and its local command.
async fn public_status(auth: &Auth, origin: Option<&str>, value: Value) -> super::Result<Value> {
    let _: Empty = body(value)?;
    let required = auth.setup_required().await?;
    let mut status = json!({
        "setup_required":required,
        "setup_token_command":auth.setup_token_command(required),
    });
    // The page learns about a move from the request it already makes at start (D478), so the
    // normal start costs nothing extra: the old address shows its handoff screen, the new one
    // offers sign-in with an old passkey.
    let movement = auth.move_status(origin).await?;
    if movement["state"] != "none" {
        status["move"] = movement;
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    //! Browser Origin and network-budget checks for the auth adapter.
    use super::*;

    /// Same-origin browser calls share a network window and CLI polls have a separate budget.
    #[tokio::test]
    async fn admission_partitions_reset_without_trusting_forwarded_headers() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let auth = Auth::new(pool, "auth.example.test", "https://auth.example.test")
            .await
            .unwrap();
        let now = 1_800_000_000;
        let source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example.test"),
        );
        headers.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        assert!(matches!(
            ingress(&auth, "login-start", &headers, source, now, false).await,
            Err(Error::Denied)
        ));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://auth.example.test"),
        );
        for _ in 0..120 {
            ingress(&auth, "session", &headers, source, now, false)
                .await
                .unwrap();
        }
        assert!(matches!(
            ingress(&auth, "login-start", &headers, source, now, false).await,
            Err(Error::Throttled)
        ));
        // Device-code requests skip the shared browser partition, and have no
        // process-wide partition of their own (per-source limits live in runtime).
        for _ in 0..1000 {
            ingress(
                &auth,
                "device-redeem",
                &HeaderMap::new(),
                source,
                now,
                false,
            )
            .await
            .unwrap();
        }
        ingress(&auth, "device-start", &HeaderMap::new(), source, now, false)
            .await
            .unwrap();
        ingress(&auth, "login-start", &headers, source, now + 60, false)
            .await
            .unwrap();
    }

    /// The K1 gate's refusal stays a 503 (the owner page keeps retrying) and carries the
    /// `server_host_silent` code the page reads to say why setup waits (#801).
    #[tokio::test]
    async fn a_silent_server_host_is_a_503_with_its_own_code() {
        let response = server_host_silent();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "server_host_silent");
    }
}
