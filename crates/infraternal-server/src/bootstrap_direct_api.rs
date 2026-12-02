//! Issues and retires join records for CLI-driven SSH setup without touching SSH.

use super::{Api, key_owner, now};
use crate::api_actions::{AuthorizedKey, bearer_token};
use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use infraternal_plugin_ssh::{
    bootstrap::{Authority, PreparedHostKey},
    direct_setup::{Completion, JoinRequest, ReleaseReference, ResumeRequest, SetupTarget},
    manifest::START,
    model::{Failure, InstallMode, Target, TargetAddress},
    probe::Check,
    transport::Secret,
};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

/// Bound the initial join request independently of any target download.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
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
            run(&api, &identity, &mut socket).await;
        })
}

/// Keep retirement ownership outside the cancellable protocol future.
async fn run(api: &Api, identity: &AuthorizedKey, socket: &mut WebSocket) {
    let Some(authority) =
        Authority::for_api_key(identity.person_id.clone(), identity.key_id.clone())
    else {
        return;
    };
    let Ok(at) = api.action_guard.authorize_identity(identity, &START).await else {
        return;
    };
    let Ok(Ok(request)) = tokio::time::timeout(REQUEST_TIMEOUT, receive(socket)).await else {
        return;
    };
    if let Ok(resume) = serde_json::from_str::<ResumeRequest>(&request) {
        if let Ok(state) = completion(api, &authority, &resume).await {
            let _ = tokio::time::timeout(REQUEST_TIMEOUT, send(socket, &state)).await;
        }
        return;
    }
    let host = Uuid::new_v4();
    let id = host.to_string();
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
    authority: &Authority,
    request: &ResumeRequest,
) -> Result<Completion, sqlx::Error> {
    let state = sqlx::query_as::<_, (bool, bool)>(
        "SELECT h.revoked_at IS NOT NULL OR EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0) OR EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id), EXISTS(SELECT 1 FROM remote_bootstrap_retirement_intents i WHERE i.host_id=h.id) FROM remote_hosts h JOIN remote_host_bootstrap b ON b.host_id=h.id WHERE h.id=? AND h.owner_id=? AND b.address=?",
    )
    .bind(request.host_id.as_bytes().as_slice())
    .bind(&authority.owner)
    .bind(&request.address)
    .fetch_optional(api.auth.pool())
    .await?;
    Ok(match state {
        Some((false, false)) => Completion::Complete,
        Some((false, true)) => Completion::Pending,
        _ => Completion::Retired,
    })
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
            version: version.to_owned(),
        },
    )
    .await?;
    let key: JoinRequest = serde_json::from_str(&receive(socket).await?)
        .map_err(|_| Failure::unsupported("The direct host join key is invalid."))?;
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
