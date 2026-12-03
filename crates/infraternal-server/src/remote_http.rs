//! Serves bounded remote enrollment and owner revocation over HTTPS; signer unlock remains a separate trusted D168 adapter, #78.

use crate::{
    auth::{ApprovedMachineJoin, Auth},
    ca::CaKeySource,
    enrollment::{EnrollmentStore, IssueConstraints, Mode, Retirement},
    remote_enrollment::RemoteEnrollment,
};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use infraternal_plugin_remote::local_retirement;
use serde::Deserialize;
use sqlx::SqlitePool;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use uuid::Uuid;

pub use infraternal_plugin_remote::enrollment::{
    JOIN_REASON_HEADER, JoinInvitation, JoinRefusalReason, JoinRequest, JoinResponse,
};

/// Rate-limits `warn` logs for unauthenticated `POST /remote/join` refusals so an
/// unauthenticated flood cannot spam `journald` (#669 P1-1).
///
/// Allows up to [`PRE_AUTH_WARN_BURST`] `warn` entries per [`PRE_AUTH_WARN_WINDOW`];
/// excess pre-auth refusals log at `debug`, and the next emitted `warn` after a
/// window reset reports how many lines were suppressed.
struct PreAuthWarnLimiter {
    state: std::sync::Mutex<PreAuthWarnWindow>,
}

/// Window state for [`PreAuthWarnLimiter`].
struct PreAuthWarnWindow {
    window_start: std::time::Instant,
    emitted: u32,
    suppressed: u64,
}

/// Maximum unauthenticated pre-auth `warn` lines emitted per window.
const PRE_AUTH_WARN_BURST: u32 = 5;
/// Length of one pre-auth `warn` rate-limit window.
const PRE_AUTH_WARN_WINDOW: Duration = Duration::from_secs(60);

impl PreAuthWarnLimiter {
    /// Create a fresh limiter with an empty burst budget.
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(PreAuthWarnWindow {
                window_start: std::time::Instant::now(),
                emitted: 0,
                suppressed: 0,
            }),
        }
    }

    /// Log a pre-auth join refusal at `warn` within the burst budget, or at `debug` once capped.
    fn log(&self, host: Option<Uuid>, reason: JoinRefusalReason, check: &'static str) {
        let now = std::time::Instant::now();
        let (emit_warn, suppressed) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if now.duration_since(guard.window_start) >= PRE_AUTH_WARN_WINDOW {
                let suppressed = guard.suppressed;
                guard.window_start = now;
                guard.emitted = 1;
                guard.suppressed = 0;
                (true, suppressed)
            } else if guard.emitted < PRE_AUTH_WARN_BURST {
                guard.emitted += 1;
                (true, 0)
            } else {
                guard.suppressed = guard.suppressed.saturating_add(1);
                (false, 0)
            }
        };
        if emit_warn {
            if let Some(host_id) = host {
                tracing::warn!(
                    event = "remote_join_refused",
                    host_id = %host_id,
                    reason = reason.as_str(),
                    check,
                    suppressed,
                    "Machine join refused"
                );
            } else {
                tracing::warn!(
                    event = "remote_join_refused",
                    reason = reason.as_str(),
                    check,
                    suppressed,
                    "Machine join refused"
                );
            }
        } else if let Some(host_id) = host {
            tracing::debug!(
                event = "remote_join_refused",
                host_id = %host_id,
                reason = reason.as_str(),
                check,
                "Machine join refused (pre-auth rate limited)"
            );
        } else {
            tracing::debug!(
                event = "remote_join_refused",
                reason = reason.as_str(),
                check,
                "Machine join refused (pre-auth rate limited)"
            );
        }
    }
}

/// Build a status-only join refusal response carrying the stable [`JOIN_REASON_HEADER`] (#669).
fn refused_join_response(status: StatusCode, reason: JoinRefusalReason) -> Response {
    (status, [(JOIN_REASON_HEADER, reason.as_str())]).into_response()
}

/// Log a post-auth machine join refusal at `warn` level with a stable reason code and failing check (#669).
fn log_join_refusal(host: Option<Uuid>, reason: JoinRefusalReason, check: &'static str) {
    if let Some(host_id) = host {
        tracing::warn!(
            event = "remote_join_refused",
            host_id = %host_id,
            reason = reason.as_str(),
            check,
            "Machine join refused"
        );
    } else {
        tracing::warn!(
            event = "remote_join_refused",
            reason = reason.as_str(),
            check,
            "Machine join refused"
        );
    }
}

/// Server-owned public transport metadata, independent of the signer lock.
#[derive(Clone)]
pub struct EnrollmentEndpoint {
    /// DER issuer pin, never private key material.
    pub ca_der: Vec<u8>,
    /// Reachable dial-out UDP/TCP address.
    pub endpoint: std::net::SocketAddr,
    /// Certificate SAN used for both legs.
    pub server_name: String,
}

/// Trusted runtime supplies the D168 source; mounting routes never unlocks it.
#[derive(Clone)]
pub struct EnrollmentService {
    /// Configured signer or cold-locked source.
    pub source: Arc<dyn CaKeySource>,
    /// Server-selected public trust and dial-out address.
    pub endpoint: EnrollmentEndpoint,
}

/// Shared state for the remote enrollment and revocation HTTP router.
#[derive(Clone)]
struct Api {
    auth: Auth,
    pool: SqlitePool,
    store: EnrollmentStore,
    source: Arc<dyn CaKeySource>,
    endpoint: EnrollmentEndpoint,
    admission: Arc<Semaphore>,
    owner_admission: Arc<Semaphore>,
    sources: Arc<crate::remote_admission::SourceSlots>,
    pre_auth_warn: Arc<PreAuthWarnLimiter>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvitationRequest {
    pub(crate) host_id: Uuid,
    pub(crate) mode: Mode,
    pub(crate) execution_uid: u32,
    #[serde(default)]
    pub(crate) expected_key_digest: Option<[u8; 32]>,
}

/// SSH and HTTPS share the exact authority checks and transport revocation scope.
#[derive(Clone)]
pub(crate) struct InvitationIssuer(Api);
impl InvitationIssuer {
    /// Construct an issuer sharing the server's auth store, enrollment ledger, and CA source.
    pub(crate) fn new(
        auth: Auth,
        pool: SqlitePool,
        store: EnrollmentStore,
        service: EnrollmentService,
    ) -> Self {
        Self(Api {
            auth,
            pool,
            store,
            source: service.source,
            endpoint: service.endpoint,
            admission: Arc::new(Semaphore::new(8)),
            owner_admission: Arc::new(Semaphore::new(8)),
            sources: Arc::new(crate::remote_admission::SourceSlots::new(2)),
            pre_auth_warn: Arc::new(PreAuthWarnLimiter::new()),
        })
    }
    /// The setup address is committed with its new host record and invitation.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn issue_bootstrap(
        &self,
        cookie: &str,
        request: InvitationRequest,
        address: &str,
        lookup: Option<&str>,
    ) -> Result<JoinInvitation, StatusCode> {
        issue_invitation(
            self.0.clone(),
            IssueAuthority::Session(cookie),
            request,
            Some((address, lookup)),
        )
        .await
    }
    /// Issue under an already scoped CLI action; the key is rechecked in the write transaction.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn issue_bootstrap_api_key(
        &self,
        key_hash: &str,
        request: InvitationRequest,
        address: &str,
        lookup: Option<&str>,
    ) -> Result<JoinInvitation, StatusCode> {
        issue_invitation(
            self.0.clone(),
            IssueAuthority::ApiKey(key_hash),
            request,
            Some((address, lookup)),
        )
        .await
    }
    /// Same authority path as initial issue, retaining existing destination metadata.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn reissue(
        &self,
        cookie: &str,
        request: InvitationRequest,
    ) -> Result<JoinInvitation, StatusCode> {
        issue_invitation(
            self.0.clone(),
            IssueAuthority::Session(cookie),
            request,
            None,
        )
        .await
    }
    /// Reissue an invitation during the same scoped CLI add-host action.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn reissue_api_key(
        &self,
        key_hash: &str,
        request: InvitationRequest,
    ) -> Result<JoinInvitation, StatusCode> {
        issue_invitation(
            self.0.clone(),
            IssueAuthority::ApiKey(key_hash),
            request,
            None,
        )
        .await
    }
    /// Issue the existing one-machine invitation for an owner-approved device-code request.
    pub(crate) async fn issue_approved_machine_join(
        &self,
        poll_token: &str,
        approval: ApprovedMachineJoin,
        now: i64,
    ) -> Result<JoinInvitation, (StatusCode, JoinRefusalReason)> {
        issue_approved_machine_join(self.0.clone(), poll_token, approval, now).await
    }
    /// The invitation of a root upgrade's successor (D376, #399): a rootful,
    /// uid-0 invitation for the same host, whose one-use token belongs to
    /// the promotion `attempt` and is bound to the staged key `key_digest`.
    /// It carries the same pins as every other invitation; redemption
    /// records a successor certificate, never the host's active one.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn issue_successor(
        &self,
        attempt: Uuid,
        host: Uuid,
        key_digest: &[u8; 32],
        now: i64,
    ) -> Result<JoinInvitation, StatusCode> {
        let token = self
            .0
            .store
            .issue_successor_token(attempt, key_digest, now)
            .await
            .map_err(|_| StatusCode::FORBIDDEN)?;
        Ok(JoinInvitation {
            host_id: host,
            mode: Mode::Rootful,
            execution_uid: 0,
            public_origin: self.0.auth.origin().to_owned(),
            token: token.secret().to_owned(),
            ca_der: B64.encode(
                self.0
                    .source
                    .public_issuer()
                    .map(|issuer| issuer.to_der())
                    .transpose()
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                    .unwrap_or_else(|| self.0.endpoint.ca_der.clone()),
            ),
            https_system_roots: self.0.source.uses_system_https(),
            https_der: self
                .0
                .source
                .https_certificate()
                .map(|leaf| leaf.to_der().map(|der| B64.encode(der)))
                .transpose()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            endpoint: Some(self.0.endpoint.endpoint),
            server_name: self.0.endpoint.server_name.clone(),
        })
    }

    /// Whether the CA key source is currently unlocked and ready to sign.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) fn ready(&self) -> bool {
        self.0.source.load().is_ok()
    }
    /// The server's public origin advertised in join invitations.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) fn origin(&self) -> &str {
        self.0.auth.origin()
    }
    /// The enrollment store shared by machine approval, bootstrap, and promotion.
    pub(crate) fn store(&self) -> &EnrollmentStore {
        &self.0.store
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationRequest {
    host_id: Uuid,
}

/// Caller credentials accepted when issuing a remote host join invitation.
#[derive(Clone, Copy)]
enum IssueAuthority<'a> {
    Session(&'a str),
    #[cfg(any(feature = "ssh", test))]
    ApiKey(&'a str),
}

/// Build enrollment routes around the migrated runtime database and a D168 signer.
/// The listener must authenticate HTTPS before the join capability is transmitted.
pub fn router(
    auth: Auth,
    pool: SqlitePool,
    source: Arc<dyn CaKeySource>,
    endpoint: EnrollmentEndpoint,
) -> Router {
    let store = EnrollmentStore::new(pool.clone());
    router_with_store(auth, pool, store, source, endpoint)
}

/// Keep the shipping API shape stable before remote trust is configured.
/// No request can create a signer or bypass the cold-start lock [168].
pub(crate) fn unavailable_router() -> Router {
    async fn unavailable() -> StatusCode {
        StatusCode::SERVICE_UNAVAILABLE
    }
    async fn join_unavailable(State(limiter): State<Arc<PreAuthWarnLimiter>>) -> Response {
        limiter.log(
            None,
            JoinRefusalReason::RemoteUnavailable,
            "remote_trust_unconfigured",
        );
        refused_join_response(
            StatusCode::SERVICE_UNAVAILABLE,
            JoinRefusalReason::RemoteUnavailable,
        )
    }
    let limiter = Arc::new(PreAuthWarnLimiter::new());
    Router::new()
        .route("/remote/invitations", post(unavailable))
        .route("/remote/join", post(join_unavailable))
        .route("/remote/revocations", post(unavailable))
        .route(local_retirement::PATH, post(unavailable))
        .with_state(limiter)
}

/// Runtime supplies the same event scope used by its admitted host transports.
pub(crate) fn router_with_store(
    auth: Auth,
    pool: SqlitePool,
    store: EnrollmentStore,
    source: Arc<dyn CaKeySource>,
    endpoint: EnrollmentEndpoint,
) -> Router {
    let api = Api {
        auth,
        pool,
        store,
        source,
        endpoint,
        admission: Arc::new(Semaphore::new(8)),
        owner_admission: Arc::new(Semaphore::new(8)),
        sources: Arc::new(crate::remote_admission::SourceSlots::new(2)),
        pre_auth_warn: Arc::new(PreAuthWarnLimiter::new()),
    };
    Router::new()
        .route("/remote/invitations", post(invite))
        .route("/remote/join", post(join))
        .route("/remote/revocations", post(revoke))
        .route(local_retirement::PATH, post(retire_local))
        .layer(axum::extract::DefaultBodyLimit::max(8192))
        .layer(from_fn_with_state(api.clone(), admission))
        .with_state(api)
}

async fn revoke(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(request): Json<RevocationRequest>,
) -> Result<StatusCode, StatusCode> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(api.auth.origin()) {
        return Err(StatusCode::FORBIDDEN);
    }
    let cookie =
        crate::auth::session_cookie_from_headers(&headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    // A locked CA cannot prevent an authorized owner from cutting public host
    // authority. Never call the signer or treat this owner permission as unlock.
    api.store
        .revoke_for_session(&crate::auth::hash(cookie), request.host_id, now()?)
        .await
        .map_err(|error| match error {
            crate::enrollment::EnrollmentError::Denied => StatusCode::FORBIDDEN,
            crate::enrollment::EnrollmentError::Storage(_) => StatusCode::SERVICE_UNAVAILABLE,
        })?;
    Ok(StatusCode::NO_CONTENT)
}

/// Accept the exact installed host's signature and say how far its removal is.
///
/// `204`: retired. For a command that sends `Prefer: respond-async`, `202` means recorded,
/// and the linked host's cleanup receipt is on its way, so ask again; `200` means recorded,
/// but the host is not linked, so waiting will not help.
///
/// A command from before #717 asks once, removes the agent after any answer but `204` and
/// so would end the receipt it waits for. Without the header the request therefore waits
/// for the receipt, until the admission deadline answers `408`.
async fn retire_local(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(request): Json<local_retirement::Request>,
) -> Result<StatusCode, StatusCode> {
    let now = now()?;
    let refused = |error| match error {
        crate::enrollment::EnrollmentError::Denied => StatusCode::FORBIDDEN,
        crate::enrollment::EnrollmentError::Storage(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    let retirement = api
        .store
        .retire_from_installation(&request, now)
        .await
        .map_err(refused)?;
    let asks_again = headers
        .get_all("prefer")
        .iter()
        .any(|value| value == local_retirement::ASKS_AGAIN);
    Ok(match retirement {
        Retirement::Complete => StatusCode::NO_CONTENT,
        Retirement::Waiting if asks_again => StatusCode::ACCEPTED,
        Retirement::Unlinked if asks_again => StatusCode::OK,
        Retirement::Waiting | Retirement::Unlinked => {
            api.store
                .wait_login_cleanup(request.host_id)
                .await
                .map_err(refused)?;
            StatusCode::NO_CONTENT
        }
    })
}

/// Bound the total time a remote enrollment HTTP request may occupy a slot.
async fn admission(State(api): State<Api>, request: Request, next: Next) -> Response {
    let is_join = request.uri().path() == "/remote/join";
    let pre_auth_warn = Arc::clone(&api.pre_auth_warn);
    tokio::time::timeout(Duration::from_secs(5), admit_request(api, request, next))
        .await
        .unwrap_or_else(|_| {
            if is_join {
                pre_auth_warn.log(None, JoinRefusalReason::RequestTimeout, "admission_timeout");
                refused_join_response(
                    StatusCode::REQUEST_TIMEOUT,
                    JoinRefusalReason::RequestTimeout,
                )
            } else {
                StatusCode::REQUEST_TIMEOUT.into_response()
            }
        })
}
/// Reserve a bounded request slot and authorize owner routes before reading their bodies.
async fn admit_request(api: Api, request: Request, next: Next) -> Response {
    let is_join = request.uri().path() == "/remote/join";
    let owner = !matches!(
        request.uri().path(),
        "/remote/join" | local_retirement::PATH
    );
    let _source = if owner {
        if request
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            != Some(api.auth.origin())
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        let Ok(token) = crate::auth::session_cookie_from_headers(request.headers()) else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        let Ok(now) = now() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Ok(session) = api.auth.session(token, now).await else {
            return StatusCode::FORBIDDEN.into_response();
        };
        let allowed =
            sqlx::query_scalar::<_, bool>("SELECT removed_at IS NULL FROM users WHERE id=?")
                .bind(&session.user_id)
                .fetch_optional(&api.pool)
                .await;
        if !matches!(allowed, Ok(Some(true))) {
            return StatusCode::FORBIDDEN.into_response();
        }
        None
    } else {
        let address = request
            .extensions()
            .get::<crate::runtime::ClientAddress>()
            .map(|v| v.0)
            .or_else(|| {
                request
                    .extensions()
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|v| v.0.ip())
            })
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let Some(permit) = api.sources.reserve(address) else {
            if is_join {
                api.pre_auth_warn
                    .log(None, JoinRefusalReason::RateLimited, "source_slot_limit");
                return refused_join_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    JoinRefusalReason::RateLimited,
                );
            }
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        Some(permit)
    };
    let semaphore = if owner {
        &api.owner_admission
    } else {
        &api.admission
    };
    let Ok(_permit) = semaphore.try_acquire() else {
        if is_join {
            api.pre_auth_warn
                .log(None, JoinRefusalReason::RateLimited, "admission_semaphore");
            return refused_join_response(
                StatusCode::TOO_MANY_REQUESTS,
                JoinRefusalReason::RateLimited,
            );
        }
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    // Includes body extraction: a slow upload cannot hold a signer slot indefinitely.
    tokio::time::timeout(Duration::from_secs(5), next.run(request))
        .await
        .unwrap_or_else(|_| {
            if is_join {
                api.pre_auth_warn
                    .log(None, JoinRefusalReason::RequestTimeout, "handler_timeout");
                refused_join_response(
                    StatusCode::REQUEST_TIMEOUT,
                    JoinRefusalReason::RequestTimeout,
                )
            } else {
                StatusCode::REQUEST_TIMEOUT.into_response()
            }
        })
}

fn now() -> Result<i64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

async fn invite(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(request): Json<InvitationRequest>,
) -> Result<Json<JoinInvitation>, StatusCode> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(api.auth.origin()) {
        return Err(StatusCode::FORBIDDEN);
    }
    let cookie =
        crate::auth::session_cookie_from_headers(&headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    issue_invitation(api, IssueAuthority::Session(cookie), request, None)
        .await
        .map(Json)
}

/// Keep authority and invitation issuance in one writer transaction.
/// Historical removal coordinates never reserve a live setup destination.
async fn issue_invitation(
    api: Api,
    authority: IssueAuthority<'_>,
    request: InvitationRequest,
    destination: Option<(&str, Option<&str>)>,
) -> Result<JoinInvitation, StatusCode> {
    if request.expected_key_digest.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let now = now()?;
    // A browser session is read on its own pool connection before the transaction opens:
    // holding a writer (or the only connection) here would starve that lookup. The host
    // INSERT below rechecks the same session inside the transaction, as before.
    let session = match authority {
        IssueAuthority::Session(cookie) => Some((
            api.auth
                .session(cookie, now)
                .await
                .map_err(|_| StatusCode::UNAUTHORIZED)?
                .user_id,
            crate::auth::hash(cookie),
        )),
        #[cfg(any(feature = "ssh", test))]
        IssueAuthority::ApiKey(_) => None,
    };
    // Drop rolls back every unpublished write on error or cancellation. The
    // invitation is assembled before commit, so certificate conversion cannot
    // strand a new host record either.
    //
    // Both authorities take SQLite's writer up front. This transaction reads
    // (the owner, a key's expiry) before it writes, and SQLite refuses to
    // upgrade such a deferred transaction with `SQLITE_BUSY_SNAPSHOT` once any
    // other writer has committed; the busy timeout cannot wait that out, so
    // adding a host beside connected hosts answered 503 (#562). `BEGIN
    // IMMEDIATE` queues for the writer instead. The helper keeps the begin safe
    // when the request's own deadline cancels it.
    let mut transaction = infraternal_plugin_api::storage::begin_immediate(&api.pool)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let (person_id, session_hash) = match (authority, session) {
        (_, Some((person_id, session_hash))) => (person_id, Some(session_hash)),
        (IssueAuthority::Session(_), None) => return Err(StatusCode::UNAUTHORIZED),
        #[cfg(any(feature = "ssh", test))]
        (IssueAuthority::ApiKey(key_hash), None) => {
            // J90 owns key expiry, scope and sliding renewal. This writer transaction
            // stays held through host creation and invitation issuance. The authorizer reads
            // its own clock after this transaction holds the writer: `now` was read before the
            // wait, and a key that expired during it must be tombstoned, not renewed.
            let person_id = api
                .auth
                .api_authorize_key_hash_tx(&mut transaction, key_hash, "hosts:write", None)
                .await
                .map_err(|_| StatusCode::FORBIDDEN)?;
            let Some(person_id) = person_id else {
                // A refusal commits: expiry tombstones and the key clock must persist
                // (the authorizer's contract). Nothing else was written yet.
                transaction
                    .commit()
                    .await
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                return Err(StatusCode::FORBIDDEN);
            };
            (person_id, None)
        }
    };
    // Each active account can provision its own host. This never unlocks the D168 signer.
    let owner: bool = sqlx::query_scalar("SELECT removed_at IS NULL FROM users WHERE id=?")
        .bind(&person_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .unwrap_or(false);
    // An invitation made by the owner's own request is for a host that runs
    // the infraternal agent. A device joins only by the passkey-approved flow
    // below (`issue_approved_machine_join`), never through this endpoint.
    if !owner
        || request.mode == Mode::Device
        || (request.mode == Mode::Rootless) == (request.execution_uid == 0)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    // An existing id must have exactly the same authority: collisions cannot move a host.
    let insert = if let Some(session_hash) = &session_hash {
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) SELECT ?,?,?,?,? FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.user_id=? AND s.unlocked=1 AND s.expires>unixepoch() AND u.removed_at IS NULL ON CONFLICT(id) DO NOTHING")
            .bind(request.host_id.as_bytes().as_slice()).bind(&person_id).bind(request.mode.as_str())
            .bind(i64::from(request.execution_uid)).bind(now).bind(session_hash).bind(&person_id).execute(&mut *transaction).await
    } else {
        // The API key was authorized with scope and expiry in this same immediate transaction.
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) SELECT ?,?,?,?,? FROM users WHERE id=? AND removed_at IS NULL ON CONFLICT(id) DO NOTHING")
            .bind(request.host_id.as_bytes().as_slice()).bind(&person_id).bind(request.mode.as_str())
            .bind(i64::from(request.execution_uid)).bind(now).bind(&person_id).execute(&mut *transaction).await
    };
    insert.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let uid: Option<i64> = sqlx::query_scalar("SELECT execution_uid FROM remote_hosts WHERE id=? AND owner_id=? AND mode=? AND revoked_at IS NULL")
        .bind(request.host_id.as_bytes().as_slice()).bind(&person_id).bind(request.mode.as_str())
        .fetch_optional(&mut *transaction).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if uid != Some(i64::from(request.execution_uid)) {
        return Err(StatusCode::FORBIDDEN);
    }
    let token = api
        .store
        .issue_authorized_in(
            &person_id,
            request.host_id,
            request.mode,
            now,
            IssueConstraints {
                // For API keys, liveness and hosts:write were checked above
                // in this same writer transaction through J90's authorization path.
                session_hash: session_hash.as_deref(),
                expected_key_digest: request.expected_key_digest.as_ref(),
            },
            &mut transaction,
        )
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if let Some((address, lookup)) = destination {
        // The preceding host INSERT owns SQLite's writer slot. Repeat the
        // destination check here for independently constructed adapters too.
        // A removed host, or one whose denial awaits its agent's cleanup receipt
        // (an abandoned setup denied by this add, #305), no longer occupies it.
        let occupied: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM remote_host_bootstrap b JOIN remote_hosts h ON h.id=b.host_id WHERE h.owner_id=? AND h.revoked_at IS NULL AND NOT EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id) AND NOT EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0) AND (b.address=? OR (? IS NOT NULL AND b.trust_lookup=?)))")
            .bind(&person_id).bind(address).bind(lookup).bind(lookup)
            .fetch_one(&mut *transaction).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if occupied {
            return Err(StatusCode::CONFLICT);
        }
        // Only the SSH bootstrap entry points pass a destination. Their
        // preflight has already verified the host runs Linux.
        sqlx::query(
            "INSERT INTO remote_host_bootstrap(host_id,address,trust_lookup,linux_at_enrollment) VALUES(?,?,?,1)",
        )
        .bind(request.host_id.as_bytes().as_slice())
        .bind(address)
        .bind(lookup)
        .execute(&mut *transaction)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        // Retire unless proven completion discharges this obligation. The
        // invitation acknowledgement may be cancelled after SQLite commits;
        // its retirement ownership must survive in that same transaction.
        sqlx::query("INSERT INTO remote_bootstrap_retirement_intents(host_id) VALUES(?)")
            .bind(request.host_id.as_bytes().as_slice())
            .execute(&mut *transaction)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    }
    let invitation = JoinInvitation {
        host_id: request.host_id,
        mode: request.mode,
        execution_uid: request.execution_uid,
        public_origin: api.auth.origin().to_owned(),
        token: token.secret().to_owned(),
        ca_der: B64.encode(
            api.source
                .public_issuer()
                .map(|issuer| issuer.to_der())
                .transpose()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                .unwrap_or(api.endpoint.ca_der),
        ),
        https_system_roots: api.source.uses_system_https(),
        https_der: api
            .source
            .https_certificate()
            .map(|leaf| leaf.to_der().map(|der| B64.encode(der)))
            .transpose()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        endpoint: Some(api.endpoint.endpoint),
        server_name: api.endpoint.server_name,
    };
    transaction
        .commit()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(invitation)
}

/// The host name to store for an approved join, from the name the machine asked with.
fn approved_name(mode: Mode, asked: &str) -> Option<String> {
    if mode == Mode::Device {
        return (asked.len() <= 63).then(|| asked.to_owned());
    }
    infraternal_plugin_api::host_name::machine_name(asked)
}

/// Publish the host and exact-key receipt together for a live owner approval.
async fn issue_approved_machine_join(
    api: Api,
    poll_token: &str,
    approval: ApprovedMachineJoin,
    now: i64,
) -> Result<JoinInvitation, (StatusCode, JoinRefusalReason)> {
    let request = approval.request;
    let host_id = request.host_id;
    let refuse = |status: StatusCode, reason: JoinRefusalReason, check: &'static str| {
        log_join_refusal(Some(host_id), reason, check);
        (status, reason)
    };
    // `execution_uid` is `None` for a device, which the host row stores as NULL
    // (migration 20261125055624). The request was validated before approval, so
    // a mode and uid that disagree here are refused again, not trusted.
    let (mode, execution_uid) = match (request.mode.as_str(), request.execution_uid) {
        ("system", Some(0)) => (Mode::Rootful, Some(0)),
        ("user", Some(uid)) if uid != 0 => (Mode::Rootless, Some(uid)),
        ("device", None) => (Mode::Device, None),
        _ => {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                JoinRefusalReason::InvalidModeUid,
                "approval_mode_uid",
            ));
        }
    };
    let expected_key_digest = request.key_digest().map_err(|_| {
        refuse(
            StatusCode::FORBIDDEN,
            JoinRefusalReason::InvalidKeyDigest,
            "approval_key_digest",
        )
    })?;
    let invitation_secret = request.receipt_token(poll_token).map_err(|_| {
        refuse(
            StatusCode::UNAUTHORIZED,
            JoinRefusalReason::InvalidReceiptToken,
            "approval_receipt_token",
        )
    })?;
    let mut transaction = api.pool.begin().await.map_err(|_| {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            JoinRefusalReason::StorageUnavailable,
            "sqlite_begin",
        )
    })?;
    // A device approval can create only its requested owner-bound host row;
    // the SELECT below refuses a row that existed before this approval.
    sqlx::query(
        "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved,hostname,login_restore_pending) \
         SELECT ?,?,?,?,?,1,?,? WHERE EXISTS (SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id \
             WHERE s.token_hash=? AND s.user_id=? AND s.unlocked=1 AND s.expires>? AND u.removed_at IS NULL AND (? OR u.owner=1 OR u.admin=1)) \
         ON CONFLICT(id) DO NOTHING",
    )
    .bind(request.host_id.as_bytes().as_slice())
    .bind(&approval.user_id)
    .bind(mode.as_str())
    .bind(execution_uid.map(i64::from))
    .bind(approval.issued_at)
    // The name the machine asked to join with (ASCII, checked at approval) is
    // its name from the first moment (#716, D339). A device has no link to report
    // one later, so it keeps exactly what it asked. A machine's name is reduced to
    // its label, as its own facts will report it later; `localhost` and addresses
    // give no name, and the D339 fallback applies until facts arrive.
    .bind(approved_name(mode, &request.hostname))
    // A fresh system approval can restore the owner's login on this enrollment.
    // Existing rows keep their original state on retries and reconnects.
    .bind(mode == Mode::Rootful)
    .bind(&approval.session_hash)
    .bind(&approval.user_id)
    .bind(now)
    .bind(mode != Mode::Device)
    .execute(&mut *transaction)
    .await
    .map_err(|_| {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            JoinRefusalReason::StorageUnavailable,
            "remote_hosts_insert",
        )
    })?;
    // The host id is chosen by the requester, so `ON CONFLICT DO NOTHING` can
    // land on a host that already exists. Accept only the row this approval
    // made (device-approved, created at the approval's own issue time), which
    // a poll retry still matches. An existing host whose join-token row is
    // gone (a finished root handover) would otherwise get a fresh receipt
    // bound to the requester's key, and a second active certificate (#559 F1).
    let stored_uid: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT execution_uid FROM remote_hosts WHERE id=? AND owner_id=? AND mode=? \
         AND revoked_at IS NULL AND device_approved=1 AND created_at=?",
    )
    .bind(request.host_id.as_bytes().as_slice())
    .bind(&approval.user_id)
    .bind(mode.as_str())
    .bind(approval.issued_at)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            JoinRefusalReason::StorageUnavailable,
            "remote_hosts_select",
        )
    })?;
    if stored_uid != Some(execution_uid.map(i64::from)) {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            JoinRefusalReason::HostConflictOrSessionExpired,
            "remote_hosts_insert_verify",
        ));
    }
    let token = api
        .store
        .issue_approved_receipt_in(
            crate::enrollment::ApprovedJoinReceipt {
                owner: &approval.user_id,
                host: request.host_id,
                mode,
                issued_at: approval.issued_at,
                expires_at: approval.expires_at,
                now,
                session_hash: &approval.session_hash,
                invitation_secret: &invitation_secret,
                expected_key_digest: &expected_key_digest,
                key_algorithm: request.key_algorithm(),
            },
            &mut transaction,
        )
        .await
        .map_err(|error| match error {
            crate::enrollment::EnrollmentError::Denied => refuse(
                StatusCode::FORBIDDEN,
                JoinRefusalReason::ReceiptDenied,
                "issue_approved_receipt",
            ),
            crate::enrollment::EnrollmentError::Storage(_) => refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                JoinRefusalReason::StorageUnavailable,
                "issue_approved_receipt_storage",
            ),
        })?;
    let invitation = JoinInvitation {
        host_id: request.host_id,
        mode,
        // A device has no uid; 0 is only the wire's filler for it.
        execution_uid: execution_uid.unwrap_or(0),
        public_origin: api.auth.origin().to_owned(),
        token: token.secret().to_owned(),
        ca_der: B64.encode(
            api.source
                .public_issuer()
                .map(|issuer| issuer.to_der())
                .transpose()
                .map_err(|_| {
                    refuse(
                        StatusCode::SERVICE_UNAVAILABLE,
                        JoinRefusalReason::IssuerUnavailable,
                        "ca_public_issuer_der",
                    )
                })?
                .unwrap_or(api.endpoint.ca_der),
        ),
        https_system_roots: api.source.uses_system_https(),
        https_der: api
            .source
            .https_certificate()
            .map(|leaf| leaf.to_der().map(|der| B64.encode(der)))
            .transpose()
            .map_err(|_| {
                refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    JoinRefusalReason::IssuerUnavailable,
                    "ca_https_certificate_der",
                )
            })?,
        // The same direct QUIC listener an Add-host invitation names. It
        // travels only to the poll-token holder over this pinned HTTPS reply,
        // inside the invitation already bound to the approved host and key,
        // so it needs no separate proof. App Windows lanes exist only on QUIC
        // (#146, D349); the public origin stays the fallback (D196, D291).
        endpoint: Some(api.endpoint.endpoint),
        server_name: api.endpoint.server_name,
    };
    transaction.commit().await.map_err(|_| {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            JoinRefusalReason::StorageUnavailable,
            "sqlite_commit",
        )
    })?;
    Ok(invitation)
}

/// The CSR bytes of a join body, or `None` unless `csr_der` is the one
/// canonical unpadded base64url spelling of at most 4096 bytes (5462
/// characters), so no alias of the same DER reaches certificate issuance.
fn canonical_csr(csr_der: &str) -> Option<Vec<u8>> {
    if csr_der.len() > 5462 {
        return None;
    }
    let der = B64.decode(csr_der).ok()?;
    (B64.encode(&der) == csr_der).then_some(der)
}

/// Fuzz hook: a join body decodes strictly, and an accepted CSR spelling is canonical.
#[cfg(any(test, feature = "parser-checks"))]
pub(crate) fn check_join_request_sample(data: &[u8]) {
    let Ok(request) = serde_json::from_slice::<JoinRequest>(data) else {
        return;
    };
    if let Some(der) = canonical_csr(&request.csr_der) {
        assert!(der.len() <= 4096);
        assert_eq!(B64.encode(&der), request.csr_der);
    }
    let Ok(encoded) = serde_json::to_vec(&request) else {
        panic!("a decoded join request does not serialise");
    };
    let Ok(again) = serde_json::from_slice::<JoinRequest>(&encoded) else {
        panic!("a re-encoded join request is refused");
    };
    assert_eq!(
        (
            again.host_id,
            again.mode.as_str(),
            &again.token,
            &again.csr_der
        ),
        (
            request.host_id,
            request.mode.as_str(),
            &request.token,
            &request.csr_der
        )
    );
}

/// `POST /remote/join`: a host redeems its invitation (or a root upgrade's
/// successor its promotion token) with a CSR, and gets its signed
/// certificate and the uid it is bound to.
async fn join(State(api): State<Api>, Json(request): Json<JoinRequest>) -> Response {
    let Some(der) = canonical_csr(&request.csr_der) else {
        api.pre_auth_warn.log(
            Some(request.host_id),
            JoinRefusalReason::InvalidCsrEncoding,
            "canonical_csr",
        );
        return refused_join_response(
            StatusCode::BAD_REQUEST,
            JoinRefusalReason::InvalidCsrEncoding,
        );
    };
    let Ok(current_now) = now() else {
        log_join_refusal(
            Some(request.host_id),
            JoinRefusalReason::ServerClockError,
            "system_time",
        );
        return refused_join_response(
            StatusCode::SERVICE_UNAVAILABLE,
            JoinRefusalReason::ServerClockError,
        );
    };
    let store = api.store;
    let certificate = match RemoteEnrollment::new(api.source, store.clone())
        .join(
            request.host_id,
            request.mode,
            &request.token,
            &der,
            current_now,
        )
        .await
    {
        Ok(certificate) => certificate,
        Err(error) => {
            let reason = error
                .reason()
                .unwrap_or(JoinRefusalReason::InvitationInvalid);
            if reason == JoinRefusalReason::InvitationInvalid {
                let check = if request.mode == Mode::Rootful {
                    "preflight_invitation_or_promotion"
                } else {
                    "preflight_invitation"
                };
                api.pre_auth_warn.log(Some(request.host_id), reason, check);
            }
            return refused_join_response(StatusCode::FORBIDDEN, reason);
        }
    };
    let Ok(admit_now) = now() else {
        log_join_refusal(
            Some(request.host_id),
            JoinRefusalReason::ServerClockError,
            "post_commit_system_time",
        );
        return refused_join_response(
            StatusCode::SERVICE_UNAVAILABLE,
            JoinRefusalReason::ServerClockError,
        );
    };
    // A root upgrade's successor (D376) is not the host yet, so ordinary
    // admission refuses its certificate by design (J415 R1); it answers as
    // uid 0 through its own check instead.
    // A device has no uid: it answers 0 on the wire, which clients ignore for
    // that mode. It is admitted by its own check, never by the host guard.
    let execution_uid = if request.mode == Mode::Device {
        if store
            .admit_device(&certificate.record.fingerprint, admit_now)
            .await
            .is_ok()
        {
            0
        } else {
            log_join_refusal(
                Some(request.host_id),
                JoinRefusalReason::PostCommitAdmission,
                "admit_device",
            );
            return refused_join_response(
                StatusCode::FORBIDDEN,
                JoinRefusalReason::PostCommitAdmission,
            );
        }
    } else if let Ok(identity) = store
        .admit(&certificate.record.fingerprint, admit_now)
        .await
    {
        identity.execution_uid
    } else if store
        .admit_successor(&certificate.record.fingerprint, admit_now)
        .await
        .is_ok()
    {
        0
    } else {
        log_join_refusal(
            Some(request.host_id),
            JoinRefusalReason::PostCommitAdmission,
            "admit_host_or_successor",
        );
        return refused_join_response(
            StatusCode::FORBIDDEN,
            JoinRefusalReason::PostCommitAdmission,
        );
    };
    Json(JoinResponse {
        certificate_der: B64.encode(certificate.der),
        execution_uid,
    })
    .into_response()
}

#[cfg(test)]
#[path = "remote_http_tests.rs"]
mod tests;

/// Exact bounded removal decoders shared by HTTP and parser fuzzing.
pub use crate::remote_removal_http::{
    decode_finish as decode_removal_finish, decode_start as decode_removal_start,
};
