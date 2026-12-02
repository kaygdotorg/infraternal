//! Issues and retires join records for CLI-driven SSH setup without touching SSH.

use super::{Api, key_owner, now, root_challenge};
use crate::api_actions::{AuthorizedKey, bearer_token};
use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use infraternal_plugin_api::authority::{SURFACE_HEADER, Surface};
use infraternal_plugin_ssh::{
    bootstrap::{Authority, PreparedHostKey},
    direct_setup::{
        Completion, JoinRequest, MAX_STAGING_BYTES, ReleaseReference, ResumeRequest, SetupTarget,
        StagingProgress,
    },
    manifest::START,
    model::{Failure, InstallMode, Target, TargetAddress},
    probe::Check,
    transport::Secret,
};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

/// Bound the initial join request independently of any target download.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Permit several SSH idle windows for validation and key generation between receipts.
const STAGING_IDLE: Duration = Duration::from_secs(90);
/// The whole staging stage, however many receipts advance. Release files are tens of MiB.
const STAGING_TOTAL: Duration = Duration::from_secs(1200);
/// After the invitation, the target must report service startup.
const START_TIMEOUT: Duration = Duration::from_secs(120);

/// Authenticate and share the existing bootstrap feature switch, limiter and audit.
pub(super) async fn upgrade(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(token) = bearer_token(&headers).filter(|_| !headers.contains_key(header::COOKIE))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let identity = match api.action_guard.authorize_token(token, &START).await {
        Ok(identity) if key_owner(&api, &identity).await => identity,
        Ok(_) => return StatusCode::FORBIDDEN.into_response(),
        Err(status) => return status.into_response(),
    };
    let surface = Surface::reported(
        headers
            .get(SURFACE_HEADER)
            .and_then(|value| value.to_str().ok()),
    );
    let Ok(activity) = api.runner.activity() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(permit) = api.sockets.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.max_message_size(4096)
        .max_frame_size(4096)
        .on_upgrade(move |mut socket| async move {
            let _activity = activity;
            let _permit = permit;
            run(&api, &identity, surface, &mut socket).await;
        })
}

/// Keep retirement ownership outside the cancellable protocol future.
async fn run(api: &Api, identity: &AuthorizedKey, surface: Surface, socket: &mut WebSocket) {
    let Some(authority) =
        Authority::for_api_key(identity.person_id.clone(), identity.key_id.clone())
    else {
        return;
    };
    let Ok(Ok(request)) = tokio::time::timeout(REQUEST_TIMEOUT, receive(socket)).await else {
        return;
    };
    // The key and Owner seat can change while the upgraded socket waits for a request.
    let Ok(at) = api.action_guard.authorize_identity(identity, &START).await else {
        return;
    };
    if let Ok(resume) = serde_json::from_str::<ResumeRequest>(&request) {
        if let Ok(Some(state)) = completion(api, identity, &resume).await {
            let _ = tokio::time::timeout(REQUEST_TIMEOUT, send(socket, &state)).await;
        }
        return;
    }
    if !key_owner(api, identity).await {
        return;
    }
    let host = Uuid::new_v4();
    let id = host.to_string();
    // A scoped key may not register a root host without the approval that the hosted route
    // also requires (D339, D427). Nothing is registered or audited before it.
    if serde_json::from_str::<SetupTarget>(&request).is_ok_and(|target| target.root) {
        let event = match root_challenge(api, identity, surface, &id).await {
            Ok(challenge) => serde_json::to_value(&challenge).ok(),
            Err(error) => Some(serde_json::json!({"error":error})),
        };
        if let Some(event) = event {
            let _ = tokio::time::timeout(REQUEST_TIMEOUT, send(socket, &event)).await;
        }
        return;
    }
    let Ok(audit) = api
        .action_guard
        .begin_audit(identity, START.id, Some(&id), at)
        .await
    else {
        return;
    };
    let backend = api.runner.enrollment_backend();
    let mut registered = false;
    let mut enabled = api.runner.enabled_changes();
    let active = *enabled.borrow_and_update();
    let result = if active {
        tokio::select! {
            biased;
            _ = enabled.changed() => Err(Failure::unsupported("Host setup was disabled.")),
            _ = backend.authority_cancelled(&authority) => Err(Failure::unsupported("This host setup session is no longer authorized.")),
            result = exchange(api, socket, &authority, host, &request, &mut registered) => result,
        }
    } else {
        Err(Failure::unsupported("Host setup was disabled."))
    };
    // Prove login and record completion before allowing the target to delete
    // its journal. The durable decision can be read if this receipt is lost.
    let result = match result {
        Ok(()) => backend.completed(&authority, host).await,
        Err(failure) => Err(failure),
    };
    if registered && result.is_err() {
        // The synchronous fence starts retirement even if its acknowledgement stalls.
        let _ = backend.retire_failed(&authority, host);
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            backend.cleanup_sessions(&authority, host),
        )
        .await;
        let _ =
            tokio::time::timeout(Duration::from_secs(5), backend.failed(&authority, host)).await;
    }
    let (state, outcome) = if result.is_ok() {
        ("complete", None)
    } else {
        ("failed", Some("setup_failed"))
    };
    let _ = api
        .action_guard
        .finish_audit(audit, state, outcome, now().unwrap_or(at))
        .await;
    let event = match result {
        Ok(()) => {
            serde_json::json!({"step":"done","host_id":host,"message":"Host setup completed."})
        }
        Err(failure) => serde_json::json!({"step":"failed","failure":failure}),
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), send(socket, &event)).await;
}

/// Read only the owner's exact host and address. A starting or retired attempt
/// never grants permission to commit the target installation.
async fn completion(
    api: &Api,
    identity: &AuthorizedKey,
    request: &ResumeRequest,
) -> Result<Option<Completion>, crate::auth::Error> {
    // Key liveness, the current Owner seat and the ledger share one snapshot.
    let mut tx = infraternal_plugin_api::storage::begin_immediate(api.auth.pool()).await?;
    let person = api
        .auth
        .api_authorize_key_hash_tx(&mut tx, &identity.key_id, "hosts:write", None)
        .await?;
    let owner = sqlx::query_scalar::<_, bool>(
        "SELECT owner=1 FROM users WHERE id=? AND removed_at IS NULL",
    )
    .bind(&identity.person_id)
    .fetch_optional(&mut *tx)
    .await?;
    if person.as_ref() != Some(&identity.person_id) || owner != Some(true) {
        tx.commit().await?;
        return Ok(None);
    }
    if request.person_id != identity.person_id {
        tx.commit().await?;
        return Ok(Some(Completion::Unmatched));
    }
    let state = sqlx::query_as::<_, (bool, bool, bool)>(
        "SELECT h.owner_id=? AND COALESCE(b.address=?,0), h.revoked_at IS NOT NULL OR EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0) OR EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id), EXISTS(SELECT 1 FROM remote_bootstrap_retirement_intents i WHERE i.host_id=h.id) FROM remote_hosts h LEFT JOIN remote_host_bootstrap b ON b.host_id=h.id WHERE h.id=?",
    )
    .bind(&identity.person_id)
    .bind(&request.address)
    .bind(request.host_id.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(match state {
        Some((true, false, false)) => Completion::Complete,
        Some((true, false, true)) => Completion::Pending,
        Some((true, true, _)) => Completion::Retired,
        Some((false, _, _)) => Completion::Unmatched,
        None => Completion::Unregistered,
    }))
}

/// The invitation goes only to the authenticated CLI, which feeds it to the target's stdin.
struct InvitationBytes(Secret);

impl AsRef<[u8]> for InvitationBytes {
    /// Keep ownership of the zeroizing buffer until the WebSocket has sent it.
    fn as_ref(&self) -> &[u8] {
        self.0.expose()
    }
}

/// Issue after signed staging, then require both the authenticated link and an
/// actual terminal before the durable completion decision.
async fn exchange(
    api: &Api,
    socket: &mut WebSocket,
    authority: &Authority,
    host: Uuid,
    request: &str,
    registered: &mut bool,
) -> Result<(), Failure> {
    let version = infraternal_plugin_api::VERSION;
    if infraternal_plugin_api::release_version::channel(version).is_none() {
        return Err(Failure::install(
            "The server has no published release for direct SSH setup.",
        ));
    }
    let request: SetupTarget = serde_json::from_str(request)
        .map_err(|_| Failure::unsupported("The direct host join record is invalid."))?;
    let target = Target {
        id: host.to_string(),
        address: TargetAddress::Manual(request.address),
        credential: None,
        mode: if request.root {
            InstallMode::Root
        } else {
            InstallMode::Rootless
        },
        root_consent: request.root,
    };
    target.validate()?;
    let check = Check::parse(request.check.as_bytes())?;
    check.authorize_mode(target.mode)?;
    let backend = api.runner.enrollment_backend();
    backend
        .preflight_existing_host(authority, &target, None)
        .await?;
    send(
        socket,
        &ReleaseReference {
            host_id: host,
            person_id: authority.owner.clone(),
            version: version.to_owned(),
        },
    )
    .await?;
    let key = staged_key(socket).await?;
    let join = backend
        .invitation_registered_with_key(
            authority,
            &target,
            &check,
            None,
            PreparedHostKey {
                host,
                digest: key.key_digest,
            },
            &mut |bound| {
                if bound != host {
                    return Err(Failure::install("The join record has the wrong host ID."));
                }
                *registered = true;
                Ok(())
            },
        )
        .await?;
    if join.host != host {
        return Err(Failure::install("The invitation has the wrong host ID."));
    }
    socket
        .send(Message::Binary(bytes::Bytes::from_owner(InvitationBytes(
            join.stdin,
        ))))
        .await
        .map_err(|_| disconnected())?;
    let started = tokio::time::timeout(START_TIMEOUT, receive(socket))
        .await
        .map_err(|_| Failure::install("The target service did not start in time."))??;
    if started != "started" {
        return Err(Failure::unsupported(
            "The host setup start receipt is invalid.",
        ));
    }
    tokio::select! {
        biased;
        _ = receive(socket) => return Err(disconnected()),
        result = async {
            backend.connected_facts(authority, host).await?;
            backend.terminal_canary(authority, host).await
        } => result?,
    }
    Ok(())
}

/// Each advancing download receipt starts one new idle window. Ping and chatter cannot extend it.
/// A total deadline also bounds the stage: a client that sends one more byte per window would
/// otherwise hold a socket permit and a pending audit record for hours.
async fn staged_key(socket: &mut WebSocket) -> Result<JoinRequest, Failure> {
    let mut saved = 0;
    let deadline = tokio::time::Instant::now() + STAGING_TOTAL;
    loop {
        let wait = (tokio::time::Instant::now() + STAGING_IDLE).min(deadline);
        let message = tokio::time::timeout_at(wait, receive(socket))
            .await
            .map_err(|_| {
                Failure::install("The target stopped reporting release download progress.")
            })??;
        if let Ok(key) = serde_json::from_str::<JoinRequest>(&message) {
            return Ok(key);
        }
        let progress: StagingProgress = serde_json::from_str(&message)
            .map_err(|_| Failure::unsupported("The direct host join key is invalid."))?;
        if progress.saved_bytes <= saved || progress.saved_bytes > MAX_STAGING_BYTES {
            return Err(Failure::unsupported(
                "The direct host staging receipt is invalid.",
            ));
        }
        saved = progress.saved_bytes;
    }
}

/// Receive a bounded text record. The WebSocket answers ping frames itself.
async fn receive(socket: &mut WebSocket) -> Result<axum::extract::ws::Utf8Bytes, Failure> {
    loop {
        match socket.recv().await {
            Some(Ok(Message::Text(text))) => return Ok(text),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            _ => return Err(disconnected()),
        }
    }
}

/// Send only a typed public event or reference.
async fn send(socket: &mut WebSocket, event: &impl serde::Serialize) -> Result<(), Failure> {
    let text = serde_json::to_string(event).map_err(|_| disconnected())?;
    socket
        .send(Message::Text(text.into()))
        .await
        .map_err(|_| disconnected())
}

/// The stream can end before any server-side action has completed.
fn disconnected() -> Failure {
    Failure::install("The direct host setup connection ended.")
}
