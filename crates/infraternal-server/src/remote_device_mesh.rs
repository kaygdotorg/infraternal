//! Run the existing mesh coordinator over a device-only control stream.

use crate::{plugins::PluginRuntime, remote_device_link::asked_to_stop};
use infraternal_link::device::{DeviceMeshAction, REPLY_DEADLINE, close};
use infraternal_plugin_api::{
    MAX_ACTION_BYTES, PluginOperation,
    channel::{Channel, MAX_CONTROL_JSON},
    node_channel::{CALL_REFUSED, NodeChannel},
};
use infraternal_protocol::{Frame, RelayWake};
use std::{future::pending, net::IpAddr, sync::Arc};
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch},
    time::Instant,
};
use uuid::Uuid;

/// Admitted devices may receive only these existing coordinator actions.
fn mesh_action(action: &str, input: &[u8]) -> Option<&'static str> {
    let action = DeviceMeshAction::decode(action)?;
    let forbidden = match action {
        DeviceMeshAction::Identity => Some("routes"),
        DeviceMeshAction::Relays => Some("serve"),
        _ => None,
    };
    if let Some(field) = forbidden
        && !serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(input)
            .is_ok_and(|fields| !fields.contains_key(field))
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
    /// Relay wakes the device sent (#837), for the coordinator to pass to the peer.
    wakes: broadcast::Sender<RelayWake>,
}

/// Wakes held for a coordinator that is busy forwarding. Older ones are dropped: the
/// coordinator forwards at most four a second per node anyway, and a device sends a new
/// wake with its next relay attempt.
const WAKE_QUEUE: usize = 8;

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
    fn is_relay_host(&self) -> bool {
        false
    }

    /// The coordinator follows its own revision subscriptions during this link.
    fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// The device's relay wakes, which the coordinator checks against its policy and passes
    /// to the other end of the pair, so that end joins the relay pair too (#837).
    fn relay_wakes(&self) -> Option<broadcast::Receiver<RelayWake>> {
        Some(self.wakes.subscribe())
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
    /// `stop` ends the transport between frames, so a close can still follow.
    pub(crate) async fn run(
        self,
        device: Uuid,
        transport: &impl Channel,
        receive: &mut infraternal_link::transport::Receive,
        stop: watch::Receiver<bool>,
    ) -> u32 {
        let (requests, input) = mpsc::channel(1);
        let wakes = broadcast::channel(WAKE_QUEUE).0;
        let channel = Arc::new(DeviceChannel {
            id: device.to_string(),
            ip: self.address,
            requests,
            changes: watch::channel(()).0,
            wakes: wakes.clone(),
        });
        tokio::select! {
            biased;
            () = self.runtime.run_device_mesh(channel) => close::UNAVAILABLE,
            code = pump(transport, receive, input, &wakes, stop) => code,
        }
    }
}

/// Read only Pings, relay wakes and replies to the one in-flight coordinator request,
/// until the link fails or `stop` asks for an end between frames. A wake is handed to
/// `wakes` and never answered: the device learns nothing about the peer it names.
async fn pump(
    transport: &impl Channel,
    receive: &mut infraternal_link::transport::Receive,
    mut input: mpsc::Receiver<Request>,
    wakes: &broadcast::Sender<RelayWake>,
    mut stop: watch::Receiver<bool>,
) -> u32 {
    let mut write = infraternal_link::transport::Transmit::default();
    let mut waiting: Option<Pending> = None;
    let mut next_id = 0_u32;
    loop {
        let deadline = waiting.as_ref().map(|call| call.deadline);
        tokio::select! {
            biased;
            () = asked_to_stop(&mut stop) => return close::UNAVAILABLE,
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
                    Frame::MeshRelayWake(wake) => {
                        let _ = wakes.send(wake);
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
    use super::{
        Channel, Frame, RelayWake, Request, broadcast, close, mesh_action, mpsc, oneshot, pump,
        watch,
    };
    use crate::remote_device_link::{close_between_frames, send_stream_close};
    use infraternal_link::transport::Receive;
    use std::{
        collections::VecDeque,
        io,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };
    use tokio::sync::Notify;

    /// A channel that, like TLS over TCP, is ruined by a write abandoned halfway.
    #[derive(Default)]
    struct Fragile {
        /// Set when a write was dropped before it finished.
        ruined: AtomicBool,
        /// Tells the test that the first write has begun.
        writing: Notify,
        /// Lets the first write finish.
        release: Notify,
        /// Every completed write, in order.
        sent: Mutex<VecDeque<u8>>,
        /// Set once the first write has been held.
        held: AtomicBool,
    }

    /// Ruins the channel unless the write that owns it completes.
    struct Abandoned<'a> {
        /// The channel's flag.
        ruined: &'a AtomicBool,
        /// Whether the write finished.
        complete: bool,
    }

    impl Drop for Abandoned<'_> {
        /// A dropped write leaves a partial record behind.
        fn drop(&mut self) {
            if !self.complete {
                self.ruined.store(true, Ordering::Release);
            }
        }
    }

    impl Channel for Fragile {
        /// The device sends nothing.
        async fn read(&self, _bytes: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        /// Hold the first write until released, and refuse a ruined channel.
        async fn write(&self, bytes: &[u8]) -> io::Result<()> {
            if self.ruined.load(Ordering::Acquire) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let mut guard = Abandoned {
                ruined: &self.ruined,
                complete: false,
            };
            if !self.held.swap(true, Ordering::AcqRel) {
                self.writing.notify_one();
                self.release.notified().await;
            }
            self.sent
                .lock()
                .map_err(|_| io::ErrorKind::Other)?
                .extend(bytes);
            guard.complete = true;
            Ok(())
        }
    }

    /// Reads back what the server wrote.
    struct Replay(Mutex<VecDeque<u8>>);

    impl Channel for Replay {
        /// Serve the recorded bytes, then end.
        fn read(&self, bytes: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
            let count = self.0.lock().map(|mut recorded| {
                let count = bytes.len().min(recorded.len());
                for (target, byte) in bytes.iter_mut().zip(recorded.drain(..count)) {
                    *target = byte;
                }
                count
            });
            std::future::ready(count.map_err(|_| io::ErrorKind::Other.into()))
        }

        /// Nothing is written back.
        fn write(&self, _bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
            std::future::ready(Err(io::ErrorKind::Unsupported.into()))
        }
    }

    /// A revocation that arrives while a policy call is being written still reaches
    /// the device, after that frame (J1400 P2-2).
    #[tokio::test]
    async fn a_revocation_during_a_write_still_sends_its_close() -> io::Result<()> {
        let channel = Fragile::default();
        let (requests, input) = mpsc::channel(1);
        let (stop, stopped) = watch::channel(false);
        let (revoke, revoked) = oneshot::channel::<()>();
        let link = async {
            let mut receive = Receive::default();
            let code = close_between_frames(
                pump(
                    &channel,
                    &mut receive,
                    input,
                    &broadcast::channel(1).0,
                    stopped,
                ),
                async {
                    let _ = revoked.await;
                    close::REVOKED
                },
                stop,
            )
            .await;
            send_stream_close(&channel, code).await;
        };
        let coordinator = async {
            let (result, _wait) = oneshot::channel();
            let request = Request {
                action: "mesh.configure",
                input: b"{}".to_vec(),
                result,
            };
            assert!(requests.send(request).await.is_ok());
            channel.writing.notified().await;
            assert!(revoke.send(()).is_ok());
            // Let the link see the revocation while its write is still pending.
            tokio::task::yield_now().await;
            channel.release.notify_one();
        };
        tokio::join!(link, coordinator);
        let sent = channel
            .sent
            .into_inner()
            .map_err(|_| io::ErrorKind::Other)?;
        let replay = Replay(Mutex::new(sent));
        let mut receive = Receive::default();
        assert!(matches!(
            receive.next(&replay).await?.frame,
            Frame::Call { call_id: 1, .. }
        ));
        let last = receive.next(&replay).await;
        assert!(
            matches!(
                last.map(|reply| reply.frame),
                Ok(Frame::Close { code, .. }) if u32::from(code) == close::REVOKED
            ),
            "the revocation close never arrived"
        );
        Ok(())
    }

    /// Keeps every write, and never has anything to read.
    #[derive(Default)]
    struct Recorded(Mutex<VecDeque<u8>>);

    impl Channel for Recorded {
        /// Nothing arrives.
        async fn read(&self, _bytes: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        /// Record the bytes.
        fn write(&self, bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
            let recorded = self.0.lock().map(|mut recorded| recorded.extend(bytes));
            std::future::ready(recorded.map_err(|_| io::ErrorKind::Other.into()))
        }
    }

    /// A relay wake from the device goes to the coordinator's wake stream and gets no
    /// answer, and the link carries on (#837).
    #[tokio::test]
    async fn a_device_relay_wake_reaches_the_coordinator() -> io::Result<()> {
        let wake = RelayWake {
            pair: [5; 16],
            session: [6; 16],
        };
        let recorded = Recorded::default();
        infraternal_link::transport::Transmit::default()
            .send(&recorded, 0, &Frame::MeshRelayWake(wake))
            .await?;
        let script = Replay(Mutex::new(
            recorded.0.into_inner().map_err(|_| io::ErrorKind::Other)?,
        ));
        let (wakes, mut heard) = broadcast::channel(4);
        let (_requests, input) = mpsc::channel(1);
        let (_stop, stopped) = watch::channel(false);
        let mut receive = Receive::default();
        // The script ends after the wake, which reads as a broken link.
        let code = pump(&script, &mut receive, input, &wakes, stopped).await;
        assert_eq!(code, close::REFUSED);
        assert_eq!(heard.try_recv().ok(), Some(wake));
        Ok(())
    }

    /// Coordinator probes work without admitting generic host or router actions.
    #[test]
    fn device_mesh_only_accepts_coordinator_calls() {
        assert_eq!(mesh_action("mesh.identity", b"{}"), Some("mesh.identity"));
        assert_eq!(mesh_action("mesh.configure", b"{}"), Some("mesh.configure"));
        assert_eq!(mesh_action("mesh.identity", br#"{ "routes": true }"#), None);
        assert_eq!(mesh_action("host.facts.read", b"{}"), None);
        assert_eq!(mesh_action("mesh.up", b"{}"), None);
        assert_eq!(
            mesh_action("mesh.relays", br#"{"relays":[]}"#),
            Some("mesh.relays"),
        );
        assert_eq!(mesh_action("mesh.relays", br#"{"serve":{}}"#), None);
        assert_eq!(mesh_action("ssh.identity", b"{}"), None);
    }
}
