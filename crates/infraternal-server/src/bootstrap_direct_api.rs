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
    direct_setup::{JoinRequest, ReleaseReference, SetupTarget},
    manifest::START,
    model::{Failure, InstallMode, Target, TargetAddress},
    probe::Check,
    transport::Secret,
};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

/// Bound both time on an idle socket and the full active setup.
const SETUP_TIMEOUT: Duration = Duration::from_secs(240);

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
    let host = Uuid::new_v4();
    let Some(authority) =
        Authority::for_api_key(identity.person_id.clone(), identity.key_id.clone())
    else {
        return;
    };
    let Ok(at) = api.action_guard.authorize_identity(identity, &START).await else {
        return;
    };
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
            result = tokio::time::timeout(SETUP_TIMEOUT, exchange(api, socket, &authority, host, &mut registered)) => {
                result.unwrap_or_else(|_| Err(Failure::install("Host setup timed out.")))
            }
        }
    } else {
        Err(Failure::unsupported("Host setup was disabled."))
    };
    // After the commit receipt, finish the join even if its reply cannot be
    // delivered. Cancelling a database commit could leave its outcome unknown.
    let result = match result {
        Ok(()) => backend.completed(&authority, host).await,
        Err(failure) => Err(failure),
    };
    if registered && result.is_err() {
        // The synchronous fence starts retirement even if its acknowledgement stalls.
        let _ = backend.retire_failed(&authority, host);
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

/// The invitation goes only to the authenticated CLI, which feeds it to the target's stdin.
struct InvitationBytes(Secret);

impl AsRef<[u8]> for InvitationBytes {
    /// Keep ownership of the zeroizing buffer until the WebSocket has sent it.
    fn as_ref(&self) -> &[u8] {
        self.0.expose()
    }
}

/// Issue after signed staging, wait for the normal authenticated host link, then
/// complete only after the CLI commits its target-side journal.
async fn exchange(
    api: &Api,
    socket: &mut WebSocket,
    authority: &Authority,
    host: Uuid,
    registered: &mut bool,
) -> Result<(), Failure> {
    let version = infraternal_plugin_api::VERSION;
    if infraternal_plugin_api::release_version::channel(version).is_none() {
        return Err(Failure::install(
            "The server has no published release for direct SSH setup.",
        ));
    }
    let request: SetupTarget = serde_json::from_str(&receive(socket).await?)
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
    if receive(socket).await? != "started" {
        return Err(Failure::unsupported(
            "The host setup start receipt is invalid.",
        ));
    }
    tokio::select! {
        biased;
        _ = receive(socket) => return Err(disconnected()),
        result = backend.connected_facts(authority, host) => result?,
    }
    send(socket, &serde_json::json!({"step":"ready"})).await?;
    if receive(socket).await? != "committed" {
        return Err(Failure::unsupported(
            "The host setup commit receipt is invalid.",
        ));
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
