//! Adapts authenticated remote transports to the existing server terminal actor, retaining durable writer ids and raw native frames [64][130], #78.

use bytes::{Bytes, BytesMut};
use futures_util::FutureExt;
use infraternal_agent::{
    channel::Channel,
    remote_native::NativeChannel,
    remote_quic::{self, BindingConnection},
    remote_tls::TcpTls,
    transport::{Receive, Transmit},
};
use infraternal_protocol::{Frame, encode_muxed_frame_into};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

// Tests observe existing ownership without extending a transport's lifetime.
#[cfg(test)]
static TEST_LINKS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<std::net::SocketAddr, std::sync::Weak<RemoteLink>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Remote TCP keeps the existing mux; native QUIC fans raw streams into bounded actor delivery.
enum LinkTransport {
    #[cfg(feature = "ssh")]
    Ssh {
        channel: infraternal_plugin_ssh::duplex::Duplex,
        _session: Arc<dyn infraternal_plugin_ssh::transport::SshSession>,
        prefix: Mutex<Option<Bytes>>,
    },
    Tcp {
        channel: TcpTls,
        receive: Mutex<Receive>,
        prefix: Mutex<Option<Bytes>>,
    },
    Quic(QuicLink),
}

/// Drain the authenticated SSH greeting prefix before reading later channel bytes.
#[cfg(feature = "ssh")]
async fn read_ssh_transport(
    channel: &infraternal_plugin_ssh::duplex::Duplex,
    prefix: &Mutex<Option<Bytes>>,
    target: &mut BytesMut,
    scratch: &mut [u8],
) -> io::Result<usize> {
    if let Some(prefix) = prefix.lock().await.take() {
        target.extend_from_slice(&prefix);
        return Ok(prefix.len());
    }
    let count = channel.read(scratch).await?;
    target.extend_from_slice(&scratch[..count]);
    Ok(count)
}

/// Preserve greeting prefixes and decode the bounded TCP-style mux for app-listener links.
async fn read_mux_transport(
    channel: &impl Channel,
    receive: &Mutex<Receive>,
    prefix: &Mutex<Option<Bytes>>,
    target: &mut BytesMut,
    observe: impl FnOnce(u32, &Frame),
) -> io::Result<usize> {
    if let Some(prefix) = prefix.lock().await.take() {
        target.extend_from_slice(&prefix);
        return Ok(prefix.len());
    }
    let mut receive = receive.lock().await;
    let decoded = receive.next(channel).await?;
    observe(decoded.stream_id, &decoded.frame);
    let mut bytes = Vec::new();
    encode_muxed_frame_into(decoded.stream_id, &decoded.frame, &mut bytes)
        .map_err(io::Error::other)?;
    let count = bytes.len();
    target.extend_from_slice(&bytes);
    Ok(count)
}

/// Authority is attached only after durable mTLS admission and guards both
/// transport directions; direct actor tests may still construct an unguarded link.
pub(crate) struct RemoteLink {
    path_proof: Option<infraternal_plugin_remote::remote_bindings::ConnectionProof>,
    // TCP has no Quinn peer accessor. Retain only its public authenticated tuple
    // in opt-in tests; this field is absent from every shipping build.
    #[cfg(all(test, feature = "mesh-transport-proof"))]
    diagnostic_peer: Option<std::net::SocketAddr>,
    transport: LinkTransport,
    authority: Option<crate::remote_guard::AuthorityGuard>,
    renewal: std::sync::atomic::AtomicBool,
    peer_caps: AtomicU64,
    greeting_sent: bool,
    priming: Arc<std::sync::Mutex<Option<crate::remote_standby::Priming>>>,
}

/// Covers cancellation while actor admission is still queued, before preparation owns it.
pub(crate) struct PrimingAdmission {
    pub(crate) state: Arc<std::sync::Mutex<Option<crate::remote_standby::Priming>>>,
    pub(crate) connection: Option<quinn::Connection>,
    pub(crate) admitted: bool,
}
impl Drop for PrimingAdmission {
    fn drop(&mut self) {
        if self.admitted {
            return;
        }
        let priming = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if priming.is_some()
            && let Some(connection) = &self.connection
        {
            connection.close(0u32.into(), b"priming admission cancelled");
        }
        // The unadmitted queue item retains no identity parking slot after this drop.
    }
}

/// One device's QUIC link: its connection, the writer binding, and the open terminal lanes.
pub(crate) struct QuicLink {
    connection: quinn::Connection,
    binding: StdMutex<Option<Arc<BindingConnection>>>,
    streams: StdMutex<Streams>,
    // Terminal opens are serialized: each holds the binding admission while it
    // opens its QUIC stream.
    terminal_open: Mutex<()>,
    incoming: Mutex<Incoming>,
    _control: mpsc::Sender<Packet>,
    output: mpsc::Sender<Packet>,
    pumps: Mutex<JoinSet<()>>,
    control_reads: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    delivery_validation: Mutex<()>,
}

/// What a write that needs a new terminal stream does when the infraternal agent has granted
/// none that is free (#562).
#[derive(Clone, Copy)]
enum StreamOpen {
    /// Wait for the agent to grant one. For writes that own their task and deadline.
    Wait,
    /// Fail at once with `WouldBlock`. For the host actor, which serves every terminal of the
    /// link on one task and must not hold them all while one waits.
    IfAvailable,
}

// Native delivery retains channel identity so queued old frames cannot affect
// a rebound durable writer. The two existing queues remain bounded.
struct Packet {
    bytes: Bytes,
    source: Arc<NativeChannel>,
}

/// The link's open reliable terminal lanes, under one bound. Stream 0 is the control lane.
#[derive(Default)]
struct Streams {
    terminal: HashMap<u32, Arc<NativeChannel>>,
    closed: bool,
}
impl Streams {
    /// Whether another terminal lane would pass the per-link bound (control lane not counted).
    fn full(&self) -> bool {
        self.terminal.len().saturating_sub(1)
            >= infraternal_plugin_api::channel::MAX_TERMINAL_STREAMS
    }
    /// Retire every lane, so no further frame is delivered on any of them.
    fn retire(&self) {
        for channel in self.terminal.values() {
            channel.retire();
        }
    }
}

impl QuicLink {
    fn streams(&self) -> std::sync::MutexGuard<'_, Streams> {
        // This mutex protects ordinary Rust maps; unwind cannot corrupt their
        // invariants. It is never held across transport I/O or an await.
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn retire(&self) {
        let mut streams = self.streams();
        streams.closed = true;
        streams.retire();
        self.connection.close(0u32.into(), b"");
    }
    fn binding(&self) -> io::Result<Arc<BindingConnection>> {
        self.binding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }
    /// The QUIC stream that carries terminal writer `stream`, opening it for an
    /// `AttachTerm` frame when the link has none yet.
    ///
    /// A new stream takes one of the link's terminal places, is bound to its writer
    /// (and marked primed on a standby link) before any terminal frame, and gets a
    /// pump that delivers the agent's frames to the host actor. `open` says whether
    /// to wait when the agent has granted no free stream.
    ///
    /// # Errors
    /// `InvalidData` for any other first frame, `WouldBlock` when the link is closed
    /// or full (or, with [`StreamOpen::IfAvailable`], when no stream is free or
    /// another open is in progress), or the transport error from opening and binding
    /// the stream.
    async fn terminal_channel(
        &self,
        stream: u32,
        frame: &Frame<'_>,
        primed: bool,
        open: StreamOpen,
    ) -> io::Result<Arc<NativeChannel>> {
        let _opening = match open {
            StreamOpen::Wait => self.terminal_open.lock().await,
            // The holder may be waiting for a stream, which this caller must not.
            StreamOpen::IfAvailable => self
                .terminal_open
                .try_lock()
                .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?,
        };
        let existing = self.streams().terminal.get(&stream).cloned();
        if let Some(channel) = existing {
            return Ok(channel);
        }
        if !matches!(frame, Frame::AttachTerm { .. }) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        {
            let streams = self.streams();
            if streams.closed || streams.full() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        let binding = self.binding()?;
        let bound = match open {
            StreamOpen::Wait => remote_quic::open_bound(&binding, stream).await?,
            StreamOpen::IfAvailable => {
                remote_quic::open_bound_if_available(&binding, stream).await?
            }
        };
        let channel = Arc::new(NativeChannel::terminal(bound)?);
        if primed {
            // Standby intent precedes Attach on this bound stream, including
            // setup that was already admitted when promotion starts.
            Transmit::default()
                .send(
                    channel.as_ref(),
                    stream,
                    &Frame::Call {
                        call_id: 0,
                        action_id: "transport.prime",
                        input_json: b"{}",
                    },
                )
                .await?;
        }

        let mut pumps = self.pumps.lock().await;
        while pumps.try_join_next().is_some() {}
        // Live terminals are bounded by the reservation above. A replaced
        // terminal's pump has been told to stop but may not have run yet, so
        // this backstop allows a full link of those beside a full link of live
        // ones. Counting them against the terminal bound itself refused the
        // first replacement on a full link and dropped the host link (#562).
        if pumps.len() > 2 * infraternal_plugin_api::channel::MAX_TERMINAL_STREAMS {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        {
            let mut streams = self.streams();
            if streams.closed {
                channel.retire();
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            streams.terminal.insert(stream, channel.clone());
        }
        pumps.spawn(pump(
            channel.clone(),
            self.output.clone(),
            self.connection.clone(),
            Receive::default(),
        ));
        Ok(channel)
    }
}

struct Incoming {
    control: mpsc::Receiver<Packet>,
    bulk: mpsc::Receiver<Packet>,
    // Actor select may cancel while channel-identity validation awaits the map.
    // Ownership stays here until delivery or explicit stale-frame retirement.
    pending: Option<Packet>,
    // A cancelled read may already own control when its outgoing FIFO fills.
    // Keep that one ordered frame while independent terminal delivery continues.
    held_control: Option<Packet>,
}

impl Drop for QuicLink {
    fn drop(&mut self) {
        self.retire();
        // JoinSet aborts every reader; no child task retains an orphaned transport.
    }
}

/// How long a freshly opened SSH link may take to deliver its Hello flight.
///
/// Production keeps the tight 5 s bound: a peer that stays silent that long is
/// not an infraternal agent worth waiting for. Test builds get a hang guard
/// instead, because their scripted peers are real `python3` processes and a
/// gate host with a load average far above its core count can take longer than
/// 5 s just to start one (admission tests failed that way, #443). Nothing
/// asserts the production expiry, and the wait still ends at the first Hello.
#[cfg(feature = "ssh")]
const SSH_GREETING_BOUND: Duration = if cfg!(test) {
    Duration::from_secs(120)
} else {
    Duration::from_secs(5)
};

impl RemoteLink {
    /// The admitted logical QUIC tuple; TCP and SSH channels cannot move below their transport.
    pub(crate) fn peer_address(&self) -> Option<std::net::SocketAddr> {
        match &self.transport {
            LinkTransport::Quic(link) => Some(link.connection.remote_address()),
            LinkTransport::Tcp { .. } => None,
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { .. } => None,
        }
    }
    /// Whether this link may carry terminal stream `stream_id`: a stream it
    /// already carries, or a new one while the link is open and under
    /// [`infraternal_plugin_api::channel::MAX_TERMINAL_STREAMS`]. Callers check this before they change any
    /// terminal route, so a refusal leaves the routes untouched.
    pub(crate) fn admits_terminal(&self, stream_id: u32) -> bool {
        let LinkTransport::Quic(link) = &self.transport else {
            return true;
        };
        let streams = link.streams();
        !streams.closed && (streams.terminal.contains_key(&stream_id) || !streams.full())
    }

    #[cfg(feature = "ssh")]
    pub(crate) fn ssh_backed(&self) -> bool {
        matches!(&self.transport, LinkTransport::Ssh { .. })
    }
    pub(crate) fn authorize(mut self, authority: crate::remote_guard::AuthorityGuard) -> Self {
        self.authority = Some(authority);
        self
    }
    pub(crate) async fn admit_operation(&self) -> io::Result<()> {
        match &self.authority {
            Some(authority) => authority.admit_operation().await,
            None => Ok(()),
        }
    }
    /// End the link's transport at once, waking its reader and writer.
    pub(crate) fn retire(&self) {
        match &self.transport {
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { .. } => {}
            LinkTransport::Tcp { channel, .. } => channel.retire(),
            LinkTransport::Quic(link) => link.retire(),
        }
    }
    pub(crate) async fn read(
        &self,
        target: &mut BytesMut,
        scratch: &mut [u8],
    ) -> io::Result<usize> {
        let Some(authority) = &self.authority else {
            return self.read_transport(target, scratch).await;
        };
        if !authority.permits() {
            self.retire();
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        tokio::select! {
            biased;
            () = authority.cancelled() => {
                self.retire();
                Err(io::ErrorKind::PermissionDenied.into())
            },
            result = self.read_transport(target, scratch) => result,
        }
    }
    /// Write under current transport authority. A cleanup-only reconnect may
    /// send greeting/liveness and the fixed refusal action, never grant work.
    /// A frame that opens a terminal stream waits until the agent grants one.
    pub(crate) async fn write(
        &self,
        stream: u32,
        frame: &Frame<'_>,
        muxed: &[u8],
    ) -> io::Result<()> {
        self.write_guarded(stream, frame, muxed, StreamOpen::Wait)
            .await
    }

    /// [`Self::write`] for the host actor: a frame that would open a terminal stream fails
    /// with `WouldBlock` at once when the agent has granted none that is free, so one
    /// terminal never holds up the others (#562). Closing a native terminal also retires
    /// it immediately if there is no room to write the Close.
    ///
    /// # Errors
    /// As [`Self::write`], plus that refusal.
    pub(crate) async fn write_without_waiting_for_a_stream(
        &self,
        stream: u32,
        frame: &Frame<'_>,
        muxed: &[u8],
    ) -> io::Result<()> {
        self.write_guarded(stream, frame, muxed, StreamOpen::IfAvailable)
            .await
    }

    /// Whether a failed write on a terminal stream left the rest of the host link usable, so
    /// only that terminal has to go (#562).
    ///
    /// True only for a QUIC link that is still open and still authorized: its terminals each
    /// have their own stream, and the control stream's liveness probes judge the link itself.
    /// The other transports carry every terminal on one byte stream, where a failed write can
    /// leave half a frame behind, so the link must be replaced.
    pub(crate) fn survives_terminal_failure(&self) -> bool {
        let LinkTransport::Quic(link) = &self.transport else {
            return false;
        };
        link.connection.close_reason().is_none()
            && !link.streams().closed
            && self
                .authority
                .as_ref()
                .is_none_or(crate::remote_guard::AuthorityGuard::permits)
    }

    /// The authority checks shared by every muxed write, then the transport write.
    async fn write_guarded(
        &self,
        stream: u32,
        frame: &Frame<'_>,
        muxed: &[u8],
        open: StreamOpen,
    ) -> io::Result<()> {
        let Some(authority) = &self.authority else {
            return self.write_transport(stream, frame, muxed, open).await;
        };
        if !authority.permits() {
            self.retire();
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // A retired host's reconnect is a delivery capability for one cleanup,
        // never a terminal/plugin/native-stream capability, even if misrouted.
        // That cleanup is the login revocation and, for a removal, the
        // uninstall request that follows its receipt (#409). Between the two,
        // a removal offers the roster (#965): `roster.sync` carries only
        // keeper-signed changes the host verifies from its own anchor, so it
        // grants nothing, and without it a host whose uninstall gate waits for
        // its own signed removal would refuse the request.
        let cleanup_frame = match frame {
            Frame::Hello { .. } | Frame::Ping { .. } | Frame::Pong { .. } => true,
            Frame::Call { action_id, .. } => {
                *action_id == "terminal.login.revoke"
                    || *action_id == "roster.sync"
                    || *action_id == infraternal_plugin_remote::UNINSTALL.id
            }
            _ => false,
        };
        if authority.cleanup_person().is_some() && !(stream == 0 && cleanup_frame) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // A root upgrade's successor answers only its proof calls before the
        // handover, and only its own uninstall once abandoned (J415 R2, R5):
        // no terminal, plugin, mesh or native-stream traffic, even if misrouted.
        if let Some(successor) = authority.successor_authority() {
            let allowed = match frame {
                Frame::Hello { .. } | Frame::Ping { .. } | Frame::Pong { .. } => true,
                Frame::Call { action_id, .. } => match successor.purpose {
                    crate::enrollment::promotion::SuccessorPurpose::Proof => {
                        crate::remote_successor::PROOF_ACTIONS.contains(action_id)
                    }
                    crate::enrollment::promotion::SuccessorPurpose::Uninstall => {
                        *action_id == infraternal_plugin_remote::UNINSTALL.id
                            || *action_id == crate::remote_successor::ABANDON
                    }
                },
                _ => false,
            };
            if !(stream == 0 && allowed) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        let _permit = authority.write_permit().await?;
        tokio::select! {
            biased;
            () = authority.cancelled() => {
                self.retire();
                Err(io::ErrorKind::PermissionDenied.into())
            },
            result = self.write_transport(stream, frame, muxed, open) => result,
        }
    }

    /// Wrap an opened SSH helper channel as a link, after reading its Hello flight.
    ///
    /// The peer's capabilities are read before the link is admitted; every byte
    /// that arrived coalesced behind the Hello is kept for the actor's ordinary
    /// greeting. Fails with `TimedOut` if no Hello arrives within
    /// [`SSH_GREETING_BOUND`].
    #[cfg(feature = "ssh")]
    pub(crate) async fn ssh(
        channel: infraternal_plugin_ssh::duplex::Duplex,
        session: Arc<dyn infraternal_plugin_ssh::transport::SshSession>,
    ) -> io::Result<Self> {
        // Publication already carries Hello behind the session receipt in one
        // write. Read that same flight before admitting capabilities, retaining
        // every coalesced byte for the actor's ordinary greeting and replay.
        let mut prefix = BytesMut::with_capacity(256);
        let peer_caps = tokio::time::timeout(SSH_GREETING_BOUND, async {
            let mut scratch = [0; 1024];
            loop {
                match infraternal_protocol::decode_muxed_frame(&prefix) {
                    Ok(decoded) => {
                        if decoded.stream_id != 0 {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        let Frame::Hello {
                            version: 1, caps, ..
                        } = decoded.frame
                        else {
                            return Err(io::ErrorKind::InvalidData.into());
                        };
                        return Ok::<_, io::Error>(caps);
                    }
                    Err(infraternal_protocol::DecodeError::Incomplete) => {}
                    Err(_) => return Err(io::ErrorKind::InvalidData.into()),
                }
                // Two canonical u32 varints add at most ten prefix bytes; keep
                // the wire's existing frame bound, including long client info.
                let remaining =
                    (infraternal_protocol::MAX_FRAME_LEN + 10).saturating_sub(prefix.len());
                if remaining == 0 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let limit = remaining.min(scratch.len());
                let count = channel.read(&mut scratch[..limit]).await?;
                if count == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                prefix.extend_from_slice(&scratch[..count]);
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(Self {
            path_proof: None,
            #[cfg(all(test, feature = "mesh-transport-proof"))]
            diagnostic_peer: None,
            transport: LinkTransport::Ssh {
                channel,
                _session: session,
                prefix: Mutex::new(Some(prefix.freeze())),
            },
            authority: None,
            renewal: std::sync::atomic::AtomicBool::new(false),
            peer_caps: peer_caps.into(),
            greeting_sent: false,
            priming: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    #[cfg(test)]
    pub(crate) async fn tcp(channel: TcpTls) -> io::Result<Self> {
        Self::tcp_admitted(channel, None).await
    }
    pub(crate) async fn tcp_admitted(
        channel: TcpTls,
        mut admission: Option<&mut crate::remote_standby::Admission>,
    ) -> io::Result<Self> {
        let mut receive = Receive::default();
        let (prefix, greeting_sent) =
            greeting(&channel, &mut receive, admission.as_deref_mut()).await?;
        let peer_caps = peer_caps(&prefix);
        // TLS losers in the outgoing dial race send no application greeting;
        // they must never supersede the winning host transport in the registry.
        Ok(Self {
            path_proof: None,
            #[cfg(all(test, feature = "mesh-transport-proof"))]
            diagnostic_peer: None,
            transport: LinkTransport::Tcp {
                channel,
                receive: Mutex::new(receive),
                prefix: Mutex::new(Some(Bytes::from(prefix))),
            },
            authority: None,
            renewal: std::sync::atomic::AtomicBool::new(false),
            peer_caps: AtomicU64::new(peer_caps),
            greeting_sent,
            priming: Arc::new(std::sync::Mutex::new(
                admission.and_then(|admission| admission.priming.take()),
            )),
        })
    }
    #[cfg(test)]
    pub(crate) async fn quic(connection: quinn::Connection) -> io::Result<Self> {
        Self::quic_admitted(connection, None).await
    }
    /// Accept a device's QUIC link and its control stream, within five seconds, spending
    /// `admission`'s standby priming when one is given.
    pub(crate) async fn quic_admitted(
        connection: quinn::Connection,
        mut admission: Option<&mut crate::remote_standby::Admission>,
    ) -> io::Result<Self> {
        let (send, receive) = tokio::time::timeout(Duration::from_secs(5), connection.accept_bi())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            .map_err(io::Error::other)?;
        let control = Arc::new(NativeChannel::control(send, receive)?);
        let mut receive = Receive::default();
        let (prefix, greeting_sent) =
            greeting(control.as_ref(), &mut receive, admission.as_deref_mut()).await?;
        let peer_caps = peer_caps(&prefix);
        let hello = infraternal_protocol::decode_muxed_frame(&prefix).map_err(io::Error::other)?;
        remote_quic::negotiate_binding(&connection, &hello.frame)?;
        let (output, bulk) = mpsc::channel(32);
        let (control_output, control_input) = mpsc::channel(8);
        control_output
            .try_send(Packet {
                bytes: Bytes::from(prefix),
                source: control.clone(),
            })
            .map_err(io::Error::other)?;
        let incoming = Incoming {
            control: control_input,
            bulk,
            pending: None,
            held_control: None,
        };
        let mut pumps = JoinSet::new();
        pumps.spawn(pump(
            control.clone(),
            control_output.clone(),
            connection.clone(),
            receive,
        ));
        Ok(Self {
            path_proof: None,
            #[cfg(all(test, feature = "mesh-transport-proof"))]
            diagnostic_peer: None,
            transport: LinkTransport::Quic(QuicLink {
                connection,
                binding: StdMutex::new(None),
                terminal_open: Mutex::new(()),
                streams: StdMutex::new(Streams {
                    terminal: HashMap::from([(0, control)]),
                    ..Streams::default()
                }),
                incoming: Mutex::new(incoming),
                _control: control_output,
                output,
                pumps: Mutex::new(pumps),
                control_reads: std::sync::atomic::AtomicBool::new(true),
                #[cfg(test)]
                delivery_validation: Mutex::new(()),
            }),
            authority: None,
            renewal: std::sync::atomic::AtomicBool::new(false),
            peer_caps: AtomicU64::new(peer_caps),
            greeting_sent,
            priming: Arc::new(std::sync::Mutex::new(
                admission.and_then(|admission| admission.priming.take()),
            )),
        })
    }

    /// Keep physical proof service with the admitted transport, including queue
    /// cancellation and link replacement; the durable host actor outlives both.
    pub(crate) fn prove_paths(
        &mut self,
        bindings: &Arc<infraternal_plugin_remote::remote_bindings::Bindings>,
    ) -> io::Result<()> {
        if let LinkTransport::Quic(link) = &self.transport {
            self.path_proof = Some(bindings.connection_proof(&link.connection)?);
        }
        Ok(())
    }

    /// Public TCP coordinates label authenticated observations, never authority
    /// or packet provenance for unrestricted terminal bytes.
    #[cfg(all(test, feature = "mesh-transport-proof"))]
    pub(crate) fn with_diagnostic_peer(mut self, peer: std::net::SocketAddr) -> Self {
        self.diagnostic_peer = Some(peer);
        self
    }

    /// Read the next frame from whichever transport carries this link.
    async fn read_transport(
        &self,
        target: &mut BytesMut,
        #[allow(unused_variables)] scratch: &mut [u8],
    ) -> io::Result<usize> {
        match &self.transport {
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh {
                channel, prefix, ..
            } => read_ssh_transport(channel, prefix, target, scratch).await,
            LinkTransport::Tcp {
                channel,
                receive,
                prefix,
            } => {
                #[cfg(all(test, feature = "mesh-transport-proof"))]
                {
                    let diagnostic_peer = self.diagnostic_peer;
                    read_mux_transport(channel, receive, prefix, target, |stream_id, frame| {
                        if matches!(frame, Frame::Output { bytes, .. } if !bytes.is_empty())
                            && let Some(peer) = diagnostic_peer
                        {
                            // Reuse the authenticated decoder at the pre-actor boundary.
                            crate::remote_autoswitch_probe::record(
                                crate::remote_autoswitch_probe::Kind::TerminalByte,
                                peer,
                                stream_id,
                            );
                        }
                    })
                    .await
                }
                #[cfg(not(all(test, feature = "mesh-transport-proof")))]
                {
                    read_mux_transport(channel, receive, prefix, target, |_, _| {}).await
                }
            }
            LinkTransport::Quic(link) => loop {
                let mut incoming = link.incoming.lock().await;
                let read_control = link
                    .control_reads
                    .load(std::sync::atomic::Ordering::Relaxed);
                if !read_control
                    && incoming
                        .pending
                        .as_ref()
                        .is_some_and(|message| message.source.native_stream_id() == Some(0))
                {
                    if incoming.held_control.is_some() {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    incoming.held_control = incoming.pending.take();
                }
                if incoming.pending.is_none() {
                    incoming.pending = if read_control {
                        incoming.held_control.take()
                    } else {
                        None
                    };
                }
                if incoming.pending.is_none() {
                    incoming.pending = tokio::select! {
                        biased;
                        _ = link.connection.closed() => return Ok(0),
                        message = async {
                            let Incoming { control, bulk, .. } = &mut *incoming;
                            tokio::select! { biased; message = control.recv(), if read_control => message, message = bulk.recv() => message }
                        } => message,
                    };
                }
                let Some(message) = incoming.pending.as_ref() else {
                    return Ok(0);
                };
                let stream = message.source.native_stream_id().unwrap_or(0);
                #[cfg(test)]
                let _validation = link.delivery_validation.lock().await;
                let mut streams = link.streams();
                if !streams
                    .terminal
                    .get(&stream)
                    .is_some_and(|current| Arc::ptr_eq(current, &message.source))
                {
                    incoming.pending = None;
                    continue;
                }
                if stream != 0
                    && matches!(infraternal_protocol::decode_muxed_frame(&message.bytes), Ok(decoded) if matches!(decoded.frame, Frame::Close { .. }))
                    && let Some(channel) = streams.terminal.remove(&stream)
                {
                    channel.retire();
                }
                drop(streams);
                // No await may follow taking pending ownership until the frame
                // is appended to the actor buffer; cancellation cannot lose it.
                let Some(message) = incoming.pending.take() else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                target.extend_from_slice(&message.bytes);
                return Ok(message.bytes.len());
            },
        }
    }

    /// Backpressure belongs to the control lane, not healthy terminal streams.
    pub(crate) fn control_read_ready(&self, ready: bool) {
        if let LinkTransport::Quic(link) = &self.transport {
            link.control_reads
                .store(ready, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub(crate) async fn hold_writer_map(
        &self,
        ready: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        if let LinkTransport::Quic(link) = &self.transport {
            let _guard = link.delivery_validation.lock().await;
            let _ = ready.send(());
            let _ = release.await;
        }
    }
    /// Whether a QUIC control packet is waiting; other transports have no queue.
    #[cfg(test)]
    pub(crate) async fn control_packet_ready(&self) -> bool {
        match &self.transport {
            LinkTransport::Quic(link) => !link.incoming.lock().await.control.is_empty(),
            LinkTransport::Tcp { .. } => false,
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { .. } => false,
        }
    }
    /// Observe bounded native ownership without waiting on an actor-held lock.
    /// Counts are streams, reader tasks, control queue, bulk queue and pending frame.
    #[cfg(test)]
    pub(crate) fn native_delivery_counts(&self) -> Option<[Option<usize>; 5]> {
        let LinkTransport::Quic(link) = &self.transport else {
            return None;
        };
        let incoming = link.incoming.try_lock().ok();
        Some([
            link.streams
                .try_lock()
                .ok()
                .map(|streams| streams.terminal.len()),
            link.pumps.try_lock().ok().map(|pumps| pumps.len()),
            incoming.as_ref().map(|incoming| incoming.control.len()),
            incoming.as_ref().map(|incoming| incoming.bulk.len()),
            incoming.as_ref().map(|incoming| {
                usize::from(incoming.pending.is_some())
                    + usize::from(incoming.held_control.is_some())
            }),
        ])
    }
    #[cfg(test)]
    pub(crate) fn register_test_probe(link: &Arc<Self>) {
        if let LinkTransport::Quic(native) = &link.transport {
            let mut probes = TEST_LINKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            probes.retain(|_, link| link.strong_count() != 0);
            probes.insert(native.connection.remote_address(), Arc::downgrade(link));
        }
    }
    #[cfg(test)]
    pub(crate) fn native_counts_for_peer(peer: std::net::SocketAddr) -> Option<[Option<usize>; 5]> {
        let link = TEST_LINKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .and_then(std::sync::Weak::upgrade)?;
        link.native_delivery_counts()
    }
    /// Fixture-only control backpressure; weak lookup adds no transport owner.
    #[cfg(test)]
    pub(crate) fn test_limit_send_window_for_peer(peer: std::net::SocketAddr, bytes: u64) -> bool {
        let link = TEST_LINKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .and_then(std::sync::Weak::upgrade);
        let Some(link) = link else {
            return false;
        };
        link.limit_send_window(bytes);
        true
    }
    /// The QUIC peer address, for tests; `None` on stream transports.
    #[cfg(test)]
    pub(crate) fn test_native_peer_address(&self) -> Option<std::net::SocketAddr> {
        match &self.transport {
            LinkTransport::Quic(link) => Some(link.connection.remote_address()),
            LinkTransport::Tcp { .. } => None,
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { .. } => None,
        }
    }

    /// Observe authenticated `STOP_SENDING` before testing a late detach.
    #[cfg(test)]
    pub(crate) fn test_received_stop_sending(&self) -> Option<u64> {
        match &self.transport {
            LinkTransport::Quic(link) => Some(link.connection.stats().frame_rx.stop_sending),
            LinkTransport::Tcp { .. } => None,
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { .. } => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn limit_send_window(&self, bytes: u64) {
        if let LinkTransport::Quic(link) = &self.transport {
            link.connection.set_send_window(bytes);
        }
    }

    /// The priming admission state of this link, with its QUIC connection
    /// when it has one.
    pub(crate) fn priming_admission(&self) -> PrimingAdmission {
        PrimingAdmission {
            state: self.priming.clone(),
            connection: match &self.transport {
                LinkTransport::Quic(link) => Some(link.connection.clone()),
                LinkTransport::Tcp { .. } => None,
                #[cfg(feature = "ssh")]
                LinkTransport::Ssh { .. } => None,
            },
            admitted: false,
        }
    }
    pub(crate) fn native(&self) -> bool {
        matches!(self.transport, LinkTransport::Quic(_))
    }
    /// The QUIC connection under this link, when it is a QUIC link: what the
    /// host registry asks whether the device still holds it (#1086).
    pub(crate) fn quic_connection(&self) -> Option<quinn::Connection> {
        match &self.transport {
            LinkTransport::Quic(link) => Some(link.connection.clone()),
            LinkTransport::Tcp { .. } => None,
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { .. } => None,
        }
    }
    /// Whether TLS over TCP carries this link: the web port's `WebSocket` link
    /// or a direct TCP link, never a QUIC or SSH one.
    pub(crate) fn over_tcp(&self) -> bool {
        matches!(self.transport, LinkTransport::Tcp { .. })
    }
    pub(crate) fn primed(&self) -> bool {
        self.priming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
    pub(crate) fn activation(&self, signal: tokio::sync::oneshot::Sender<()>) -> io::Result<()> {
        *self
            .priming
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?
            .activation
            .lock()
            .map_err(|_| io::ErrorKind::Other)? = Some(signal);
        Ok(())
    }
    /// The actor never waits for plugin joins while publishing promotion.
    pub(crate) async fn promote(&self) -> io::Result<()> {
        self.admit_operation().await?;
        let priming = self
            .priming
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .take()
            .ok_or(io::ErrorKind::InvalidInput)?;
        priming
            .activation
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .take()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .send(())
            .map_err(|()| io::ErrorKind::BrokenPipe)?;
        // Dropping priming releases the parking slot after actor queue admission.
        Ok(())
    }

    /// Owns a bounded flight; an exact Attach may recreate a retired binding.
    /// Binding stays inside the flight so the actor and sibling readers keep progressing.
    pub(crate) async fn write_encoded_terminal(
        &self,
        stream: u32,
        encoded: &[u8],
    ) -> io::Result<()> {
        let LinkTransport::Quic(link) = &self.transport else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let channel = link.streams().terminal.get(&stream).cloned();
        let write = async {
            if let Some(channel) = channel {
                return channel.write(encoded).await;
            }
            let decoded = infraternal_protocol::decode_frame(encoded)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            if decoded.wire_len != encoded.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if !matches!(decoded.frame, Frame::AttachTerm { .. }) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            // Promotion removed incomplete shadow owners. Only Attach may
            // establish their replacement; data cannot invent a writer binding.
            self.write_transport(stream, &decoded.frame, encoded, StreamOpen::Wait)
                .await
        };
        let Some(authority) = &self.authority else {
            return write.await;
        };
        let _permit = authority.write_permit().await?;
        tokio::select! {
            biased;
            () = authority.cancelled() => Err(io::ErrorKind::PermissionDenied.into()),
            result = write => result,
        }
    }

    /// Cancellation may happen before binding, so this never creates a stream.
    pub(crate) fn retire_writer(&self, stream: u32) -> std::future::Ready<()> {
        if let LinkTransport::Quic(link) = &self.transport
            && let Some(channel) = link.streams().terminal.remove(&stream)
        {
            channel.retire();
        }
        std::future::ready(())
    }

    /// Promotion joins setup first, then removes bindings no cached-ready writer owns.
    pub(crate) fn retain_writers(&self, writers: &[u32]) -> std::future::Ready<()> {
        if let LinkTransport::Quic(link) = &self.transport {
            link.streams().terminal.retain(|stream, channel| {
                let keep = *stream == 0 || writers.contains(stream);
                if !keep {
                    channel.retire();
                }
                keep
            });
        }
        std::future::ready(())
    }

    pub(crate) fn peer_capabilities(&self) -> u64 {
        self.peer_caps.load(Ordering::Acquire)
    }
    #[cfg(test)]
    pub(crate) fn supports_server_paths(&self) -> bool {
        self.peer_capabilities() & infraternal_plugin_api::channel::SERVER_PATH_PROPOSALS != 0
    }

    pub(crate) fn supports_renewal(&self) -> bool {
        self.renewal.load(std::sync::atomic::Ordering::Acquire)
    }
    /// Whether the agent's Hello offered live host identity rotation.
    pub(crate) fn supports_identity_rotation(&self) -> bool {
        self.peer_capabilities() & infraternal_plugin_api::channel::LIVE_IDENTITY_ROTATION != 0
    }
    pub(crate) fn hello(&self, frame: &Frame<'_>) -> io::Result<()> {
        if let Frame::Hello { caps, .. } = frame {
            self.peer_caps.store(*caps, Ordering::Release);
            self.renewal.store(
                caps & infraternal_agent::remote_renewal::LIVE_RENEWAL != 0,
                std::sync::atomic::Ordering::Release,
            );
        }
        if let LinkTransport::Quic(link) = &self.transport {
            *link
                .binding
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(
                remote_quic::negotiate_binding(&link.connection, frame)?,
            ));
        }
        Ok(())
    }

    /// Write one muxed frame on whichever transport carries this link.
    async fn write_transport(
        &self,
        stream: u32,
        frame: &Frame<'_>,
        muxed: &[u8],
        open: StreamOpen,
    ) -> io::Result<()> {
        if self.greeting_sent && stream == 0 && matches!(frame, Frame::Hello { version: 1, .. }) {
            return Ok(());
        }
        match &self.transport {
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { channel, .. } => channel.write(muxed).await,
            LinkTransport::Tcp { channel, .. } => channel.write(muxed).await,
            LinkTransport::Quic(link) => {
                let terminal_close = stream != 0 && matches!(frame, Frame::Close { .. });
                let existing = link.streams().terminal.get(&stream).cloned();
                let channel = if let Some(channel) = existing {
                    channel
                } else {
                    // Peer retirement may win the race with the consumer's
                    // detach. Cleanup is idempotent; other frames still need
                    // a live binding, and odd/control ids cannot invent one.
                    if terminal_close && stream & 1 == 0 {
                        #[cfg(all(test, feature = "mesh-transport-proof", target_os = "linux"))]
                        if std::env::var_os("ACCEPTANCE_STANDING_STAGES").is_some() {
                            crate::remote_autoswitch_probe::record(
                                crate::remote_autoswitch_probe::Kind::TerminalDetachAlreadyRetired,
                                link.connection.remote_address(),
                                stream,
                            );
                        }
                        return Ok(());
                    }
                    link.terminal_channel(stream, frame, self.primed(), open)
                        .await?
                };
                let mut transmit = Transmit::default();
                let send = transmit.send(channel.as_ref(), stream, frame);
                let result = if terminal_close && matches!(open, StreamOpen::IfAvailable) {
                    // A flow-controlled Close must not block the host actor from
                    // consuming Pongs. Its write deadline can outlast the host's
                    // measured reply allowance and take healthy terminals down.
                    send.now_or_never()
                        .unwrap_or_else(|| Err(io::ErrorKind::WouldBlock.into()))
                } else {
                    send.await
                };
                if terminal_close {
                    #[cfg(all(test, feature = "mesh-transport-proof", target_os = "linux"))]
                    if result.is_err() && std::env::var_os("ACCEPTANCE_STANDING_STAGES").is_some() {
                        crate::remote_autoswitch_probe::record(
                            crate::remote_autoswitch_probe::Kind::TerminalDetachWriteError,
                            link.connection.remote_address(),
                            stream,
                        );
                    }
                    // A peer can stop receiving before local detach is sent.
                    // Retire this channel even after a partial/failed Close:
                    // no later frame may follow it, and its writer-local error
                    // must not make the actor discard the host connection.
                    drop(result);
                    link.streams().terminal.remove(&stream);
                    channel.retire();
                    Ok(())
                } else {
                    result
                }
            }
        }
    }
}

fn peer_caps(prefix: &[u8]) -> u64 {
    match infraternal_protocol::decode_muxed_frame(prefix) {
        Ok(infraternal_protocol::DecodedMuxedFrame {
            frame: Frame::Hello {
                version: 1, caps, ..
            },
            ..
        }) => caps,
        _ => 0,
    }
}

/// Send final retirement on an authenticated link before creating any host actor.
pub(crate) async fn send_retirement(channel: &impl Channel) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut receive = Receive::default();
        let first = receive.next(channel).await?;
        if first.stream_id != 0
            || !matches!(
                first.frame,
                Frame::Hello { version: 1, .. } | Frame::Ping { .. }
            )
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Transmit::default()
            .send(
                channel,
                0,
                &Frame::Close {
                    code: infraternal_protocol::CLOSE_INSTALL_RETIRED,
                    reason: "This installation was retired.",
                },
            )
            .await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// Give the QUIC peer a bounded chance to read retirement before dropping
/// the connection. Wait for its control stream so it can receive the frame.
pub(crate) async fn send_quic_retirement(connection: quinn::Connection) {
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let (send, receive) = connection.accept_bi().await.map_err(io::Error::other)?;
        let control = NativeChannel::control(send, receive)?;
        send_retirement(&control).await?;
        connection.closed().await;
        Ok::<_, io::Error>(())
    })
    .await;
}

/// A ledger-admitted candidate may prove liveness without replacing the host.
/// Path proof remains bounded; only an admitted optional standby wait outlives it.
async fn greeting<C: Channel>(
    channel: &C,
    receive: &mut Receive,
    admission: Option<&mut crate::remote_standby::Admission>,
) -> io::Result<(Vec<u8>, bool)> {
    let prefix = tokio::time::timeout(Duration::from_secs(5), async {
        let first = receive.next(channel).await?;
        let probe = if first.stream_id == 0 {
            match first.frame {
                Frame::Ping { nonce, sent_us } => Some((nonce, sent_us)),
                _ => None,
            }
        } else {
            None
        };
        let mut prefix = Vec::new();
        if let Some((nonce, sent_us)) = probe {
            Transmit::default()
                .send(channel, 0, &Frame::Pong { nonce, sent_us })
                .await?;
            let next = receive.next(channel).await?;
            if next.stream_id != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            match next.frame {
                Frame::Hello { version: 1, .. } => {
                    encode_muxed_frame_into(0, &next.frame, &mut prefix)
                        .map_err(io::Error::other)?;
                }
                Frame::Call {
                    call_id: 0,
                    action_id: "transport.standby",
                    input_json,
                } => {
                    return Ok::<Option<(Vec<u8>, bool)>, io::Error>(Some((
                        Vec::new(),
                        crate::remote_standby::wants_prime(input_json)?,
                    )));
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        } else {
            if first.stream_id != 0 || !matches!(first.frame, Frame::Hello { version: 1, .. }) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            encode_muxed_frame_into(0, &first.frame, &mut prefix).map_err(io::Error::other)?;
        }
        Ok::<Option<(Vec<u8>, bool)>, io::Error>(Some((prefix, false)))
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let (prefix, prime) = prefix.ok_or(io::ErrorKind::InvalidData)?;
    if !prefix.is_empty() {
        return Ok((prefix, false));
    }
    let admission = admission.ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
    Ok((admission.hello(channel, receive, prime).await?, true))
}

/// Forward frames from a native stream and report its closure on the host queue.
async fn pump(
    channel: Arc<NativeChannel>,
    output: mpsc::Sender<Packet>,
    connection: quinn::Connection,
    mut receive: Receive,
) {
    let stream = channel.native_stream_id().unwrap_or(0);
    loop {
        let Ok(decoded) = receive.next(channel.as_ref()).await else {
            if stream == 0 {
                channel.retire();
                connection.close(0u32.into(), b"");
            } else {
                let mut bytes = Vec::new();
                if encode_muxed_frame_into(
                    stream,
                    &Frame::Close {
                        code: 1013,
                        reason: "remote stream unavailable",
                    },
                    &mut bytes,
                )
                .is_ok()
                {
                    // Stream death is otherwise invisible on a live host link. Wait for the
                    // bounded actor queue so its writer-local Close handling can retire this
                    // terminal instead of losing the only notification of EOF or reset.
                    let _ = output
                        .send(Packet {
                            bytes: Bytes::from(bytes),
                            source: channel.clone(),
                        })
                        .await;
                }
            }
            return;
        };
        #[cfg(all(test, feature = "mesh-transport-proof"))]
        if matches!(decoded.frame, Frame::Output { bytes, .. } if !bytes.is_empty()) {
            crate::remote_autoswitch_probe::record(
                crate::remote_autoswitch_probe::Kind::TerminalByte,
                connection.remote_address(),
                stream,
            );
        }
        let mut bytes = Vec::new();
        if encode_muxed_frame_into(stream, &decoded.frame, &mut bytes).is_err() {
            return;
        }
        // One bounded queue for the actor; no unbounded per-host output buffer.
        if output
            .send(Packet {
                bytes: Bytes::from(bytes),
                source: channel.clone(),
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
impl RemoteLink {
    /// Observe the actual authenticated connection close in measurement fixtures.
    #[cfg(test)]
    pub(crate) fn test_connection_for_peer(
        peer: std::net::SocketAddr,
    ) -> Option<quinn::Connection> {
        let link = TEST_LINKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .and_then(std::sync::Weak::upgrade)?;
        match &link.transport {
            LinkTransport::Quic(native) => Some(native.connection.clone()),
            LinkTransport::Tcp { .. } => None,
            #[cfg(feature = "ssh")]
            LinkTransport::Ssh { .. } => None,
        }
    }
}

/// Focused regressions for terminal stream closure delivery under host queue pressure.
#[cfg(test)]
mod pump_regression_tests {
    use super::*;

    /// A QUIC terminal EOF waits for room and then delivers its synthetic close frame.
    #[tokio::test]
    async fn j1264_pump_delivers_synthetic_close_after_the_host_queue_drains() {
        let (link, _control, _listener, _endpoint, peer) =
            crate::remote_runtime::tests::native_link_pair().await;
        let hello = Frame::Hello {
            version: 1,
            caps: remote_quic::REMOTE_WRITER_BINDING,
            client_info: "pump regression",
        };
        let binding = remote_quic::negotiate_binding(&peer, &hello).unwrap();
        let LinkTransport::Quic(quic) = &link.transport else {
            unreachable!("native fixture creates a QUIC link");
        };
        let control_source = quic
            .streams()
            .terminal
            .get(&0)
            .expect("the control stream is registered")
            .clone();
        for _ in 0..32 {
            quic.output
                .try_send(Packet {
                    bytes: Bytes::from_static(b"queued host packet"),
                    source: control_source.clone(),
                })
                .expect("the bounded host queue has 32 slots");
        }

        let session_id = [3; 16];
        let attach = Frame::AttachTerm {
            session_id: &session_id,
            last_out_seq: 0,
            last_in_seq: 0,
        };
        let (server_stream, client_stream) = tokio::join!(
            quic.terminal_channel(42, &attach, false, StreamOpen::Wait),
            remote_quic::accept_bound(&binding),
        );
        let _server_stream = server_stream.unwrap();
        let mut client_stream = client_stream.unwrap();
        client_stream.send.finish().unwrap();

        let pump_finished_while_full = {
            let mut pumps = quic.pumps.lock().await;
            tokio::time::timeout(Duration::from_millis(100), pumps.join_next())
                .await
                .is_ok()
        };

        let mut incoming = quic.incoming.lock().await;
        for _ in 0..32 {
            incoming
                .bulk
                .recv()
                .await
                .expect("queued host packets remain available to the actor");
        }
        let packet = tokio::time::timeout(Duration::from_secs(1), incoming.bulk.recv())
            .await
            .expect("the released slot lets the pump finish its close")
            .expect("the synthetic terminal close is delivered");
        assert!(
            !pump_finished_while_full,
            "the terminal pump must wait while its reliable close has no queue slot"
        );
        let decoded = infraternal_protocol::decode_muxed_frame(&packet.bytes).unwrap();
        assert_eq!(decoded.stream_id, 42);
        assert!(matches!(
            decoded.frame,
            Frame::Close {
                code: 1013,
                reason: "remote stream unavailable"
            }
        ));
        drop(incoming);
        let mut pumps = quic.pumps.lock().await;
        while pumps.try_join_next().is_some() {}
    }
}
