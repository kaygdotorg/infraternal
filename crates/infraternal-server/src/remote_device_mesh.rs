//! Run the existing mesh coordinator over a device-only control stream.

use crate::plugins::PluginRuntime;
use infraternal_link::device::{DeviceMeshAction, REPLY_DEADLINE, close};
use infraternal_plugin_api::{
    MAX_ACTION_BYTES, PluginOperation,
    channel::{Channel, MAX_CONTROL_JSON},
    node_channel::{CALL_REFUSED, NodeChannel},
};
use infraternal_protocol::Frame;
use std::{future::pending, net::IpAddr, sync::Arc};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::Instant,
};
use uuid::Uuid;

/// Admitted devices may receive only these existing coordinator actions.
fn mesh_action(action: &str, input: &[u8]) -> Option<&'static str> {
    let action = DeviceMeshAction::decode(action)?;
    if action == DeviceMeshAction::Identity
        && !serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(input)
            .is_ok_and(|fields| !fields.contains_key("routes"))
    {
        return None;
    }
    Some(action.name())
}

/// One coordinator call waiting to be delivered.
struct Request {
    /// An action selected from the device mesh allowlist.
    action: &'static str,
    /// Bounded snapshot data or a small identity probe.
    input: Vec<u8>,
    /// The coordinator receives only this request's matching reply.
    result: oneshot::Sender<Result<Vec<u8>, &'static str>>,
}

/// A single outstanding call on the one mux stream.
struct Pending {
    /// This connection's correlation identifier.
    id: u32,
    /// Stop the link if the device holds the coordinator's request open.
    deadline: Instant,
    /// Completion for the coordinator worker.
    result: oneshot::Sender<Result<Vec<u8>, &'static str>>,
}

/// A coordinator channel constructed from the admitted UUID and transport address.
struct DeviceChannel {
    /// The certificate's ledger UUID, never a device-supplied label.
    id: String,
    /// The source of the authenticated HTTPS connection.
    ip: IpAddr,
    /// Delivers one outstanding action at a time.
    requests: mpsc::Sender<Request>,
    /// Keeps the coordinator's change stream alive for this connection.
    changes: watch::Sender<()>,
}

impl NodeChannel for DeviceChannel {
    /// Use the ledger UUID as the coordinator's node identity.
    fn id(&self) -> &str {
        &self.id
    }

    /// Supply the address observed by the trusted HTTPS ingress.
    fn observed_ip(&self) -> IpAddr {
        self.ip
    }

    /// A phone cannot serve the server's relay or listener roles.
    fn is_server(&self) -> bool {
        false
    }

    /// The coordinator follows its own revision subscriptions during this link.
    fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// Send only a bounded, recognized coordinator request.
    fn call(&self, action: &str, input: Vec<u8>) -> PluginOperation<'_, Vec<u8>> {
        let action = (input.len() <= MAX_ACTION_BYTES)
            .then(|| mesh_action(action, &input))
            .flatten();
        Box::pin(async move {
            let action = action.ok_or(CALL_REFUSED)?;
            let (result, wait) = oneshot::channel();
            self.requests
                .send(Request {
                    action,
                    input,
                    result,
                })
                .await
                .map_err(|_| "Device control link closed.")?;
            wait.await.map_err(|_| "Device control link closed.")?
        })
    }
}

/// An enabled mesh runtime and the peer address observed by the ingress.
pub(crate) struct DeviceMeshContext {
    /// Only this runtime's mesh lifecycle entry may open a device worker.
    pub(crate) runtime: PluginRuntime,
    /// Trusted observed peer address (it is never taken from a frame).
    pub(crate) address: IpAddr,
}

impl DeviceMeshContext {
    /// Tie the coordinator and its transport to the same admitted link lifetime.
    pub(crate) async fn run(
        self,
        device: Uuid,
        transport: &impl Channel,
        receive: &mut infraternal_link::transport::Receive,
    ) -> u32 {
        let (requests, input) = mpsc::channel(1);
        let channel = Arc::new(DeviceChannel {
            id: device.to_string(),
            ip: self.address,
            requests,
            changes: watch::channel(()).0,
        });
        tokio::select! {
            biased;
            () = self.runtime.run_device_mesh(channel) => close::UNAVAILABLE,
            code = pump(transport, receive, input) => code,
        }
    }
}

/// Read only Pings and replies to the one in-flight coordinator request.
async fn pump(
    transport: &impl Channel,
    receive: &mut infraternal_link::transport::Receive,
    mut input: mpsc::Receiver<Request>,
) -> u32 {
    let mut write = infraternal_link::transport::Transmit::default();
    let mut waiting: Option<Pending> = None;
    let mut next_id = 0_u32;
    loop {
        let deadline = waiting.as_ref().map(|call| call.deadline);
        tokio::select! {
            biased;
            () = expire(deadline) => return close::UNAVAILABLE,
            frame = receive.next(transport) => {
                let Ok(frame) = frame else { return close::REFUSED };
                if frame.stream_id != 0 {
                    return close::REFUSED;
                }
                match frame.frame {
                    Frame::Ping { nonce, sent_us } => {
                        if write.send(transport, 0, &Frame::Pong { nonce, sent_us }).await.is_err() {
                            return close::REFUSED;
                        }
                    }
                    Frame::Result { call_id, ok, json } => {
                        let Some(call) = waiting.take() else { return close::REFUSED };
                        if call_id != call.id || json.len() > MAX_CONTROL_JSON {
                            return close::REFUSED;
                        }
                        let _ = call.result.send(if ok { Ok(json.to_vec()) } else { Err(CALL_REFUSED) });
                    }
                    _ => return close::REFUSED,
                }
            }
            request = input.recv(), if waiting.is_none() => {
                let Some(request) = request else { return close::UNAVAILABLE };
                next_id = next_id.wrapping_add(1);
                let call = Frame::Call { call_id: next_id, action_id: request.action, input_json: &request.input };
                if write.send(transport, 0, &call).await.is_err() {
                    return close::REFUSED;
                }
                waiting = Some(Pending { id: next_id, deadline: Instant::now() + REPLY_DEADLINE, result: request.result });
            }
        }
    }
}

/// Hold the timeout branch idle only while there is no outstanding request.
async fn expire(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline).await;
    } else {
        pending::<()>().await;
    }
}

/// Verify the device worker's call boundary with no database or sockets.
#[cfg(test)]
mod tests {
    use super::mesh_action;

    /// Coordinator probes work without admitting generic host or router actions.
    #[test]
    fn device_mesh_only_accepts_coordinator_calls() {
        assert_eq!(mesh_action("mesh.identity", b"{}"), Some("mesh.identity"));
        assert_eq!(mesh_action("mesh.configure", b"{}"), Some("mesh.configure"));
        assert_eq!(mesh_action("mesh.identity", br#"{ "routes": true }"#), None);
        assert_eq!(mesh_action("host.facts.read", b"{}"), None);
        assert_eq!(mesh_action("mesh.up", b"{}"), None);
        assert_eq!(mesh_action("ssh.identity", b"{}"), None);
    }
}
