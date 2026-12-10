//! Authenticate a device over the ordered carrier supplied by the platform.

use crate::{
    device::{DEVICE_CAPS, DEVICE_MESH_CAP, HTTPS_KEEPALIVE, REPLY_DEADLINE},
    enrollment::Mode,
    join::Joined,
    quic::{ALPN, HANDSHAKE_DEADLINE, client_tls_config},
    server_leaf_floor::ServerLeafFloor,
    transport::{Receive, Transmit},
};
use infraternal_plugin_api::{
    MAX_ACTION_BYTES,
    channel::{Channel, MAX_CONTROL_JSON},
};
use infraternal_protocol::Frame;
use rustls::pki_types::ServerName;
use std::{future::Future, io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{Mutex, broadcast},
    time::{Instant, sleep_until},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// Actions allowed on the mesh control stream.
pub use crate::device::DeviceMeshAction;
/// What [`DeviceStream::run_mesh`] sends for each pair the device relays (#837).
pub use infraternal_protocol::RelayWake;

/// A close delivered by the verified server before it admitted the device.
#[derive(Debug)]
struct AdmissionClose(u16);

impl std::fmt::Display for AdmissionClose {
    /// Describe the authenticated refusal without returning response contents.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "device admission closed ({})", self.0)
    }
}

impl std::error::Error for AdmissionClose {}

/// Recover an authenticated admission close from a failed device stream open.
#[must_use]
pub fn admission_close_code(error: &io::Error) -> Option<u16> {
    error
        .get_ref()?
        .downcast_ref::<AdmissionClose>()
        .map(|close| close.0)
}

/// One mutable control session over a platform-authenticated, upgraded byte carrier.
pub struct DeviceStream<S> {
    /// Inner TLS confines the enrolled key and device frames to the pinned server.
    control: OrderedControl<TlsStream<S>>,
    /// Bounded frame decoder for the single muxed control stream.
    receive: Receive,
    /// Reusable write buffer for control frames.
    transmit: Transmit,
    /// Liveness probe counter.
    nonce: u64,
    /// Whether the server granted the device-only configuration stream.
    mesh_enabled: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> DeviceStream<S> {
    /// Verify inner TLS and the server-leaf floor, then exchange the device Hello.
    ///
    /// The platform must first authenticate the outer HTTPS origin and supply
    /// an ordered, binary WebSocket carrier from its device-only route.
    /// # Errors
    /// Refuses invalid trust, identity, leaf ordering, ALPN or Hello.
    pub async fn connect(
        carrier: S,
        joined: &Joined,
        floor: &ServerLeafFloor,
        client_info: &str,
    ) -> io::Result<Self> {
        Self::open(carrier, joined, floor, client_info, DEVICE_CAPS).await
    }

    /// Require the device-only mesh capability as part of the authenticated Hello.
    /// # Errors
    /// Reports a failed TLS or Hello exchange, or the server declining mesh control.
    pub async fn connect_mesh(
        carrier: S,
        joined: &Joined,
        floor: &ServerLeafFloor,
        client_info: &str,
    ) -> io::Result<Self> {
        Self::open(carrier, joined, floor, client_info, DEVICE_MESH_CAP).await
    }

    /// Handshake policy shared by diagnostic and mesh-capable device links.
    async fn open(
        carrier: S,
        joined: &Joined,
        floor: &ServerLeafFloor,
        client_info: &str,
        requested: u64,
    ) -> io::Result<Self> {
        if joined.mode != Mode::Device {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let config = client_tls_config(&joined.identity, std::slice::from_ref(&joined.ca))?;
        let name = ServerName::try_from(joined.server_name.clone())
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let stream = tokio::time::timeout(
            HANDSHAKE_DEADLINE,
            TlsConnector::from(Arc::new(config)).connect(name, carrier),
        )
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let (_, session) = stream.get_ref();
        if session.alpn_protocol() != Some(ALPN) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let leaf = session
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        floor.admit(leaf.as_ref())?;
        let (reader, writer) = tokio::io::split(stream);
        let mut link = Self {
            control: OrderedControl {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            },
            receive: Receive::default(),
            transmit: Transmit::default(),
            nonce: 0,
            mesh_enabled: false,
        };
        link.transmit
            .send(
                &link.control,
                0,
                &Frame::Hello {
                    version: 1,
                    caps: requested,
                    client_info,
                },
            )
            .await?;
        let caps = match link.reply().await? {
            Frame::Hello {
                version: 1, caps, ..
            } => caps,
            Frame::Close { code, .. } => return Err(io::Error::other(AdmissionClose(code))),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if caps & requested != requested {
            return Err(io::ErrorKind::Unsupported.into());
        }
        link.mesh_enabled = caps & requested & DEVICE_MESH_CAP != 0;
        Ok(link)
    }

    /// Read a muxed reply from the one allowed control stream.
    async fn reply(&mut self) -> io::Result<Frame<'_>> {
        let reply = tokio::time::timeout(REPLY_DEADLINE, self.receive.next(&self.control))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        if reply.stream_id != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(reply.frame)
    }

    /// Round-trip a liveness nonce on the authenticated stream.
    /// # Errors
    /// Reports either direction closing, timeout, or an unexpected reply.
    /// Drop the link on error or if the call is cancelled after it starts.
    pub async fn ping(&mut self) -> io::Result<Duration> {
        self.nonce = self.nonce.wrapping_add(1);
        let nonce = self.nonce;
        let started = tokio::time::Instant::now();
        self.transmit
            .send(&self.control, 0, &Frame::Ping { nonce, sent_us: 0 })
            .await?;
        match self.reply().await? {
            Frame::Pong { nonce: echoed, .. } if echoed == nonce => Ok(started.elapsed()),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Read the terminal notification while the link is idle.
    /// # Errors
    /// Reports EOF or an unsolicited frame the device does not yet support.
    pub async fn wait_for_close(&mut self) -> io::Result<u16> {
        let reply = self.receive.next(&self.control).await?;
        match reply.frame {
            Frame::Close { code, .. } if reply.stream_id == 0 => Ok(code),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Apply only coordinator instructions on a negotiated device mesh stream.
    /// An idle probe shares the stream with coordinator calls, so a Call can
    /// arrive while a Pong is pending without losing either response.
    /// The handler owns the node's policy transaction. A refusal returns an
    /// empty response body, and the entire link ends on invalid protocol data.
    ///
    /// Each wake from `wakes` goes to the server as one `MeshRelayWake` frame
    /// (#837): the device relays a peer, and the server asks that peer to join the
    /// same relay pair. Wakes that lag behind are dropped; a later relay attempt
    /// sends a fresh one.
    /// # Errors
    /// Reports missing negotiation, timeout or transport/protocol failure.
    pub async fn run_mesh<F, Pending>(
        &mut self,
        wakes: broadcast::Receiver<RelayWake>,
        handle: F,
    ) -> io::Result<u16>
    where
        F: FnMut(DeviceMeshAction, Vec<u8>) -> Pending,
        Pending: Future<Output = Option<Vec<u8>>>,
    {
        if !self.mesh_enabled {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        drive_mesh(
            &self.control,
            &mut self.receive,
            &mut self.transmit,
            &mut self.nonce,
            wakes,
            handle,
        )
        .await
    }
}

/// Keep the authenticated control connection alive while dispatching its bounded calls.
async fn drive_mesh<F, Pending>(
    control: &impl Channel,
    receive: &mut Receive,
    transmit: &mut Transmit,
    nonce: &mut u64,
    mut wakes: broadcast::Receiver<RelayWake>,
    mut handle: F,
) -> io::Result<u16>
where
    F: FnMut(DeviceMeshAction, Vec<u8>) -> Pending,
    Pending: Future<Output = Option<Vec<u8>>>,
{
    let mut probe = None;
    let mut wake = Instant::now() + HTTPS_KEEPALIVE;
    // A closed wake source stays closed; stop polling it.
    let mut wakes_open = true;
    loop {
        let reply = tokio::select! {
            biased;
            () = sleep_until(wake) => {
                if probe.is_some() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                *nonce = nonce.wrapping_add(1);
                transmit.send(control, 0, &Frame::Ping {
                    nonce: *nonce,
                    sent_us: 0,
                }).await?;
                probe = Some(*nonce);
                wake = Instant::now() + REPLY_DEADLINE;
                continue;
            }
            reply = receive.next(control) => reply?,
            relay = wakes.recv(), if wakes_open => {
                match relay {
                    Ok(relay) => transmit.send(control, 0, &Frame::MeshRelayWake(relay)).await?,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => wakes_open = false,
                }
                continue;
            }
        };
        if reply.stream_id != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (call_id, action, input) = match reply.frame {
            Frame::Close { code, .. } => return Ok(code),
            Frame::Pong { nonce, .. } if probe == Some(nonce) => {
                probe = None;
                wake = Instant::now() + HTTPS_KEEPALIVE;
                continue;
            }
            Frame::Call {
                call_id,
                action_id,
                input_json,
            } if input_json.len() <= MAX_ACTION_BYTES => {
                let action =
                    DeviceMeshAction::decode(action_id).ok_or(io::ErrorKind::PermissionDenied)?;
                (call_id, action, input_json.to_vec())
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let busy_since = Instant::now();
        let result = tokio::time::timeout(REPLY_DEADLINE, handle(action, input))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
            .filter(|bytes| bytes.len() <= MAX_CONTROL_JSON);
        transmit
            .send(
                control,
                0,
                &Frame::Result {
                    call_id,
                    ok: result.is_some(),
                    json: result.as_deref().unwrap_or(b"{}"),
                },
            )
            .await?;
        // Nothing was read while the call ran, so that time counts against
        // neither the idle interval nor a pending Pong. The reply may be buffered.
        wake += busy_since.elapsed();
    }
}

/// Adapts one ordered TLS connection to the shared mux codec.
struct OrderedControl<S> {
    /// Serializes access to the TLS reader.
    reader: Mutex<ReadHalf<S>>,
    /// Serializes access to the TLS writer.
    writer: Mutex<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Channel for OrderedControl<S> {
    /// Limit the time a partial incoming frame may occupy the channel.
    fn frame_timeout(&self) -> Option<Duration> {
        Some(REPLY_DEADLINE)
    }

    /// Read decrypted bytes in order.
    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.reader.lock().await.read(bytes).await
    }

    /// Write and flush one mux frame under its reply deadline.
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        tokio::time::timeout(REPLY_DEADLINE, async {
            let mut writer = self.writer.lock().await;
            writer.write_all(bytes).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }
}

/// Exercise the coordinator and keepalive interleaving over an in-memory carrier.
#[cfg(test)]
mod tests {
    use super::*;

    /// A reply buffered behind a call that takes almost its whole deadline still
    /// counts, so the healthy link stays up (J1400 P2-1).
    #[tokio::test(start_paused = true)]
    async fn a_slow_call_does_not_time_out_a_buffered_pong() -> io::Result<()> {
        let (device, server) = tokio::io::duplex(4096);
        let channel = |stream| {
            let (reader, writer) = tokio::io::split(stream);
            OrderedControl {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            }
        };
        let (device, server) = (channel(device), channel(server));
        let mut reader = Receive::default();
        let mut writer = Transmit::default();
        let mut nonce = 0;
        let client = drive_mesh(
            &device,
            &mut reader,
            &mut writer,
            &mut nonce,
            broadcast::channel(1).1,
            |_, _| async {
                // sleep: virtual time standing in for a slow policy install.
                tokio::time::sleep(Duration::from_millis(4950)).await;
                Some(b"true".to_vec())
            },
        );
        let coordinator = async {
            let mut read = Receive::default();
            let mut write = Transmit::default();
            let Frame::Ping { nonce, sent_us } = read.next(&server).await?.frame else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            // sleep: virtual time before the call and the reply both arrive.
            tokio::time::sleep(Duration::from_millis(100)).await;
            write
                .send(
                    &server,
                    0,
                    &Frame::Call {
                        call_id: 1,
                        action_id: "mesh.configure",
                        input_json: b"{}",
                    },
                )
                .await?;
            write
                .send(&server, 0, &Frame::Pong { nonce, sent_us })
                .await?;
            assert!(matches!(
                read.next(&server).await?.frame,
                Frame::Result { call_id: 1, .. }
            ));
            write
                .send(
                    &server,
                    0,
                    &Frame::Close {
                        code: 17,
                        reason: "",
                    },
                )
                .await
        };
        let (device_result, coordinator_result) = tokio::join!(client, coordinator);
        assert_eq!(device_result?, 17);
        coordinator_result
    }

    /// A relay wake handed to the link reaches the server as one `MeshRelayWake`
    /// frame on the control stream, between calls and probes (#837).
    #[tokio::test(start_paused = true)]
    async fn a_relay_wake_goes_to_the_server() -> io::Result<()> {
        let (device, server) = tokio::io::duplex(1024);
        let channel = |stream| {
            let (reader, writer) = tokio::io::split(stream);
            OrderedControl {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            }
        };
        let (device, server) = (channel(device), channel(server));
        let mut reader = Receive::default();
        let mut writer = Transmit::default();
        let mut nonce = 0;
        let (wakes, waiting) = broadcast::channel(4);
        let sent = RelayWake {
            pair: [3; 16],
            session: [4; 16],
        };
        wakes.send(sent).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let client = drive_mesh(
            &device,
            &mut reader,
            &mut writer,
            &mut nonce,
            waiting,
            |_, _| std::future::ready(None),
        );
        let coordinator = async {
            let mut read = Receive::default();
            let mut write = Transmit::default();
            let frame = read.next(&server).await?;
            assert_eq!(frame.stream_id, 0);
            assert!(matches!(
                frame.frame,
                Frame::MeshRelayWake(RelayWake { pair, session })
                    if pair == sent.pair && session == sent.session
            ));
            write
                .send(
                    &server,
                    0,
                    &Frame::Close {
                        code: 17,
                        reason: "",
                    },
                )
                .await
        };
        let (device_result, coordinator_result) = tokio::join!(client, coordinator);
        coordinator_result?;
        assert_eq!(device_result?, 17);
        drop(wakes);
        Ok(())
    }

    /// A policy call remains usable while the client's idle probe is outstanding.
    #[tokio::test(start_paused = true)]
    async fn mesh_calls_can_arrive_before_keepalive_pong() -> io::Result<()> {
        let (device, server) = tokio::io::duplex(1024);
        let channel = |stream| {
            let (reader, writer) = tokio::io::split(stream);
            OrderedControl {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            }
        };
        let (device, server) = (channel(device), channel(server));
        let mut reader = Receive::default();
        let mut writer = Transmit::default();
        let mut nonce = 0;
        let client = drive_mesh(
            &device,
            &mut reader,
            &mut writer,
            &mut nonce,
            broadcast::channel(1).1,
            |action, input| {
                assert_eq!(action, DeviceMeshAction::Configure);
                assert_eq!(input, b"{}");
                std::future::ready(Some(b"true".to_vec()))
            },
        );
        let coordinator = async {
            let mut read = Receive::default();
            let mut write = Transmit::default();
            let start = Instant::now();
            let Frame::Ping { nonce, sent_us } = read.next(&server).await?.frame else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            assert_eq!(start.elapsed(), HTTPS_KEEPALIVE);
            write
                .send(
                    &server,
                    0,
                    &Frame::Call {
                        call_id: 7,
                        action_id: "mesh.configure",
                        input_json: b"{}",
                    },
                )
                .await?;
            assert!(matches!(
                read.next(&server).await?.frame,
                Frame::Result {
                    call_id: 7,
                    ok: true,
                    json: b"true"
                }
            ));
            write
                .send(&server, 0, &Frame::Pong { nonce, sent_us })
                .await?;
            write
                .send(
                    &server,
                    0,
                    &Frame::Close {
                        code: 17,
                        reason: "",
                    },
                )
                .await
        };
        let (device_result, coordinator_result) = tokio::join!(client, coordinator);
        coordinator_result?;
        assert_eq!(device_result?, 17);
        Ok(())
    }
}
