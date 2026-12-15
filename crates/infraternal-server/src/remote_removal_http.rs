//! Bounded same-origin adapters for managed removal: a dry run and an exact approval (D427). Also the owner's Inbox
//! reports of the access a revoked person left behind while the host stayed (D356, D398); a
//! removal itself keeps none. D369 Forget uses that same window to cancel unreachable cleanup
//! without a machine-side effect.
use crate::{auth::Auth, remote_removal::Removal};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;
/// Shared state for the bounded removal and report handlers.
#[derive(Clone)]
struct Api {
    auth: Auth,
    removal: Removal,
    admission: Arc<Semaphore>,
}
/// A handler failure carried as a response so a protected-host refusal can add its plain reason.
struct Refusal(Response);
impl From<StatusCode> for Refusal {
    /// Keep the bare status for every other refusal.
    fn from(status: StatusCode) -> Self {
        Self(status.into_response())
    }
}
impl IntoResponse for Refusal {
    /// Pass the already-built response through to axum.
    fn into_response(self) -> Response {
        self.0
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// Public selection; parsing grants no removal authority.
pub struct Start {
    host_id: Uuid,
    #[serde(default = "default_uninstall")]
    uninstall: bool,
}
fn default_uninstall() -> bool {
    true
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// The host and the review from its dry run, deliberately without Debug or serialization.
pub struct Finish {
    host_id: Uuid,
    review: String,
}
/// Mount the bounded same-origin removal and Forget routes and the owner's Inbox access
/// reports, all with shared owner authority and bounded in body size, time and concurrency.
pub(crate) fn router(auth: Auth, removal: Removal) -> Router {
    Router::new()
        .route("/remote/hosts/actions", post(actions))
        .route("/remote/hosts/remove/start", post(start))
        .route("/remote/hosts/remove/finish", post(finish))
        .route("/remote/revocations", post(revoke))
        .route("/remote/hosts/reauth/start", post(reauth_start))
        .route("/remote/hosts/reauth/finish", post(reauth_finish))
        .route("/remote/hosts/access-reports", post(access_reports))
        .route(
            "/remote/hosts/access-reports/dismiss",
            post(dismiss_access_report),
        )
        .route("/remote/hosts/forget", post(forget))
        .layer(axum::extract::DefaultBodyLimit::max(32768))
        .layer(axum::middleware::from_fn(deadline))
        .with_state(Api {
            auth,
            removal,
            admission: Arc::new(Semaphore::new(8)),
        })
}
async fn deadline(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    tokio::time::timeout(std::time::Duration::from_secs(15), next.run(request))
        .await
        .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}
/// The signed-in session token behind a removal request and the time it was judged at. Exactly
/// one `Origin`, the primary address, is accepted.
fn authority<'a>(api: &Api, headers: &'a HeaderMap) -> Result<(&'a str, i64), StatusCode> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().and_then(|v| v.to_str().ok()) != Some(&*api.auth.origin())
        || origins.next().is_some()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let token =
        crate::auth::session_cookie_from_headers(headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let now = crate::runtime::unix_seconds().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok((token, now))
}
/// Admit one bounded owner request, using its existing session read to detect an expired admin window.
async fn body(
    api: &Api,
    incoming: axum::extract::Request,
    fresh: bool,
) -> Result<(String, i64, Vec<u8>, tokio::sync::OwnedSemaphorePermit), Refusal> {
    let (parts, body) = incoming.into_parts();
    let (token, now) = authority(api, &parts.headers)?;
    let session = api.auth.session(token, now).await.map_err(|error| {
        if matches!(error, crate::auth::Error::Denied) {
            Refusal::from(StatusCode::UNAUTHORIZED)
        } else {
            failure(&error)
        }
    })?;
    if fresh {
        session
            .require_admin_window(&api.auth.admin_window, now)
            .map_err(|e| failure(&e))?;
    }
    let permit = api
        .admission
        .clone()
        .try_acquire_owned()
        .map_err(|_| Refusal::from(StatusCode::TOO_MANY_REQUESTS))?;
    let bytes = axum::body::to_bytes(body, 32768)
        .await
        .map_err(|_| Refusal::from(StatusCode::PAYLOAD_TOO_LARGE))?;
    Ok((token.to_owned(), now, bytes.to_vec(), permit))
}
/// Let the signed-in owner review the removal before the exact action tap.
async fn start(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<Json<Value>, Refusal> {
    let (token, now, bytes, _permit) = body(&api, incoming, false).await?;
    let input = decode_start(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    api.removal
        .start(&token, input.host_id, input.uninstall, now)
        .await
        .map(Json)
        .map_err(|error| failure(&error))
}
/// Turn the spent browser review into a typed D427 challenge.
async fn finish(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<impl IntoResponse, Refusal> {
    let (surface, address) = requester(&incoming);
    let (token, now, bytes, _permit) = body(&api, incoming, false).await?;
    let input = decode_finish(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    api.removal
        .request_browser_removal(
            &token,
            input.host_id,
            Some(&input.review),
            surface,
            address,
            now,
        )
        .await
        .map(|event| (StatusCode::PRECONDITION_REQUIRED, Json(event)))
        .map_err(|error| failure(&error))
}

/// Route the legacy revoke-only operation through the same host action gate.
async fn revoke(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<impl IntoResponse, Refusal> {
    let (surface, address) = requester(&incoming);
    let (token, now, bytes, _permit) = body(&api, incoming, false).await?;
    let input: Forget = decode(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    api.removal
        .request_browser_removal(&token, input.host_id, None, surface, address, now)
        .await
        .map(|event| (StatusCode::PRECONDITION_REQUIRED, Json(event)))
        .map_err(|error| failure(&error))
}

/// Trust the address from ingress. A claimed adapter name carries no authority.
fn requester(
    request: &axum::extract::Request,
) -> (
    infraternal_plugin_api::authority::Surface,
    Option<std::net::IpAddr>,
) {
    use infraternal_plugin_api::authority::{SURFACE_HEADER, Surface};
    let surface = match request
        .headers()
        .get(SURFACE_HEADER)
        .and_then(|value| value.to_str().ok())
    {
        Some(label) => Surface::reported(Some(label)),
        None => Surface::Web,
    };
    let address = request
        .extensions()
        .get::<crate::runtime::ClientAddress>()
        .map(|source| source.0);
    (surface, address)
}

/// Preserve safe failure categories without returning database diagnostics or proof contents.
fn failure(error: &crate::auth::Error) -> Refusal {
    match error {
        crate::auth::Error::Denied | crate::auth::Error::Webauthn => StatusCode::FORBIDDEN.into(),
        // The one answer for a closed admin window (#563): the page renews with a passkey tap.
        crate::auth::Error::FreshRequired => StatusCode::PRECONDITION_REQUIRED.into(),
        crate::auth::Error::Throttled => StatusCode::TOO_MANY_REQUESTS.into(),
        crate::auth::Error::Invalid | crate::auth::Error::Json => StatusCode::BAD_REQUEST.into(),
        // 409 with the plain reason: the host is the infraternal agent on your server (#901, Q10).
        crate::auth::Error::ServerAgentProtected => Refusal(
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": error.to_string(),
                    "code": "server_agent",
                })),
            )
                .into_response(),
        ),
        _ => StatusCode::SERVICE_UNAVAILABLE.into(),
    }
}

/// Prepare a host-bound renewal challenge without needing fresh admin authority.
async fn reauth_start(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<Json<Value>, Refusal> {
    let (token, now, bytes, _permit) = body(&api, incoming, false).await?;
    let input: Forget = decode(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    api.removal
        .reauth_start(&token, input.host_id, now)
        .await
        .map(Json)
        .map_err(|error| failure(&error))
}

/// A proof for the pending host-bound renewal; decoding alone grants no authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReauthFinish {
    host_id: Uuid,
    ceremony: String,
    proof: Value,
}

/// Complete a real passkey verification and keep the existing signed-in session.
async fn reauth_finish(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<Json<Value>, Refusal> {
    let (token, now, bytes, _permit) = body(&api, incoming, false).await?;
    let input: ReauthFinish = decode(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    api.removal
        .reauth_finish(&token, input.host_id, &input.ceremony, input.proof, now)
        .await
        .map_err(|error| failure(&error))?;
    Ok(Json(serde_json::json!({"ok":true})))
}

/// D398: the owner's Inbox reports. Read-only; POST like the other routes in this module, so that
/// the browser always sends the Origin the shared admission checks.
async fn access_reports(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<Json<Value>, Refusal> {
    let (token, now, bytes, _permit) = body(&api, incoming, false).await?;
    // The request says nothing; an empty object is the only body.
    let _: serde_json::Map<String, Value> =
        decode(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    api.removal
        .access_reports(&token, now)
        .await
        .map(Json)
        .map_err(|error| failure(&error))
}

/// The report the owner dismisses, by the host and person it names.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dismiss {
    host_id: Uuid,
    person_id: Uuid,
}

/// D398: dismiss one Inbox report. Answers 404 when it is not the owner's or is already gone.
async fn dismiss_access_report(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<Json<Value>, Refusal> {
    let (token, now, bytes, _permit) = body(&api, incoming, false).await?;
    let input: Dismiss = decode(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    match api
        .removal
        .dismiss_access_report(&token, input.host_id, input.person_id, now)
        .await
    {
        Ok(true) => Ok(Json(serde_json::json!({"dismissed": true}))),
        Ok(false) => Err(Refusal::from(StatusCode::NOT_FOUND)),
        Err(error) => Err(failure(&error)),
    }
}

/// A Forget selection carries only a host UUID; the transaction derives ownership and state.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forget {
    host_id: Uuid,
}

/// Forget only within the same-origin owner's admin window, with the existing bounded decoder.
/// A closed window answers 428 like removal, so the page can renew and retry (#563).
async fn forget(
    State(api): State<Api>,
    incoming: axum::extract::Request,
) -> Result<Json<Value>, Refusal> {
    let (token, now, bytes, _permit) = body(&api, incoming, true).await?;
    let input: Forget = decode(&bytes).map_err(|_| Refusal::from(StatusCode::BAD_REQUEST))?;
    api.removal
        .forget_browser(&token, input.host_id, now)
        .await
        .map(Json)
        .map_err(|error| match error {
            crate::auth::Error::FreshRequired => StatusCode::PRECONDITION_REQUIRED.into(),
            crate::auth::Error::ServerAgentProtected => failure(&error),
            _ => StatusCode::FORBIDDEN.into(),
        })
}

/// Describe the removal action to a signed-in account.
async fn actions(State(api): State<Api>, headers: HeaderMap) -> Result<Json<Value>, Refusal> {
    let (token, now) = authority(&api, &headers)?;
    let session = api
        .auth
        .session(token, now)
        .await
        .map_err(|_| Refusal::from(StatusCode::FORBIDDEN))?;
    let owner: bool = sqlx::query_scalar("SELECT removed_at IS NULL FROM users WHERE id=?")
        .bind(&session.user_id)
        .fetch_one(api.removal.pool())
        .await
        .map_err(|_| Refusal::from(StatusCode::SERVICE_UNAVAILABLE))?;
    if !owner {
        return Err(StatusCode::FORBIDDEN.into());
    }
    Ok(Json(
        serde_json::json!({"id":infraternal_plugin_remote::REMOVE.id,"label":infraternal_plugin_remote::REMOVE.summary,"instructions":infraternal_plugin_remote::REMOVE.instructions}),
    ))
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, crate::auth::Error> {
    if bytes.len() > 32768 || bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(crate::auth::Error::Invalid);
    }
    serde_json::from_slice(bytes).map_err(|_| crate::auth::Error::Invalid)
}
/// Decode the exact bounded removal selection; authorization remains with the handler.
/// # Errors
/// Refuses positional arrays, duplicates, unknown fields and excessive input.
pub fn decode_start(bytes: &[u8]) -> Result<Start, crate::auth::Error> {
    decode(bytes)
}
/// Decode the exact bounded host and review; parsing never authorizes a mutation.
/// # Errors
/// Refuses malformed objects, duplicates, unknown fields and invalid review lengths.
pub fn decode_finish(bytes: &[u8]) -> Result<Finish, crate::auth::Error> {
    let request: Finish = decode(bytes)?;
    if request.review.is_empty() || request.review.len() > 128 {
        return Err(crate::auth::Error::Invalid);
    }
    Ok(request)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn removal_parsers_refuse_positional_duplicate_and_unbounded_inputs() {
        assert!(decode_start(br#"["11111111-2222-3333-4444-555555555555",true]"#).is_err());
        assert!(decode_start(br#"{"host_id":"11111111-2222-3333-4444-555555555555","host_id":"11111111-2222-3333-4444-555555555555"}"#).is_err());
        assert!(
            decode_start(br#"{"host_id":"11111111-2222-3333-4444-555555555555"}"#)
                .unwrap()
                .uninstall
        );
        assert!(
            decode_finish(br#"{"host_id":"11111111-2222-3333-4444-555555555555","review":""}"#)
                .is_err()
        );
        assert!(decode_finish(&vec![b' '; 32769]).is_err());
    }
}
