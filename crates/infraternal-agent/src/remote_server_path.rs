//! Moves the host's one authenticated server connection onto plugin-proposed paths and back, below QUIC, without a reconnect [128,198,215,263], #201.
//!
//! Every QUIC connection names the enrolled server address. Its `PathSocket`
//! decides where datagrams physically go. A mesh proposal moves the live
//! connection in place: a fresh encrypted probe announces the selected route,
//! and the server's shared endpoint maps admitted source aliases and
//! authenticates every datagram. Streams, writer
//! bindings and terminal offsets never change, so no application data is
//! replayed or reattached. While on the mesh the host asks for an acknowledgement every
//! probe interval; the first unanswered probe after one RTT plus a margin
//! returns the connection to the enrolled address, resending a bounded recent
//! history of encrypted mesh datagrams at once.
//!
//! A TCP connection (UDP to the enrolled address unavailable) cannot move. It
//! keeps the earlier behaviour: a separately proven QUIC connection to the mesh
//! address replaces it.
use super::{
    Connected, RemoteIdentity, dial_preferred,
    dial_runtime::DialRuntime,
    quic_session_on,
    supervisor::{LinkNotes, MAX_BACKOFF, check_retirement, is_retired, retry_delay},
};
use crate::{channel::Channel, daemon, remote_quic, remote_tls};
use infraternal_plugin_api::server_path::{ServerLink, ServerLinkKind, ServerLinkReason};
use infraternal_plugin_remote::remote_path_socket::{Path, PathSocket};
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

/// Starts the HTTPS link beside a silent direct dial.
#[path = "remote_https_race.rs"]
mod https_race;
/// Moves a device that links over the web port onto the mesh, and back (#1086).
#[path = "remote_mesh_move.rs"]
mod mesh_move;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Acknowledgement requests while on the mesh; this is the path's idle cost.
const MESH_PROBE_INTERVAL: Duration = Duration::from_millis(100);
/// Beyond one RTT: the server's 25 ms maximum ACK delay plus scheduling jitter.
const MESH_PROBE_MARGIN: Duration = Duration::from_millis(50);
/// Negotiated copies carry data during detection. Allocate 15 ms for the
/// next existing probe and 30 ms for ACK delay/scheduling in the RTT+50 ms target.
const BACKUP_PROBE_INTERVAL: Duration = Duration::from_millis(15);
const BACKUP_PROBE_MARGIN: Duration = Duration::from_millis(30);
/// A switched path must answer within this much beyond two RTTs (a possible
/// `WireGuard` handshake, then the server's reply) before it is used.
const SWITCH_MARGIN: Duration = Duration::from_millis(200);
/// Deadline for the single liveness ping sent on a live server link after a
/// host network-change event (#580). If the server does not answer within this
/// window, the old link is dropped at once and a fresh dial starts.
const NETWORK_CHANGE_PING_DEADLINE: Duration = Duration::from_secs(1);

/// Upper bound on the RTT-scaled QUIC liveness probe deadline for high-latency
/// healthy links such as satellite links (J1552 P2-6, #580).
const NETWORK_CHANGE_PING_MAX_DEADLINE: Duration = Duration::from_secs(3);

/// Compute the QUIC liveness probe deadline for a link whose smoothed RTT is
/// `rtt`: at least [`NETWORK_CHANGE_PING_DEADLINE`] (1 s) and up to
/// [`NETWORK_CHANGE_PING_MAX_DEADLINE`] (3 s) so a 700 ms RTT link with jitter
/// or one lost datagram is not dropped on a network change (J1552 P2-6, #580).
fn quic_ping_deadline(rtt: Duration) -> Duration {
    NETWORK_CHANGE_PING_DEADLINE
        .max(rtt.saturating_mul(2) + Duration::from_millis(200))
        .min(NETWORK_CHANGE_PING_MAX_DEADLINE)
}

/// Send an ack-eliciting QUIC liveness probe (with one retry halfway through
/// `deadline` so a single lost datagram does not drop a live link) and return
/// `true` if the server sends an authenticated frame within `deadline`. Causes
/// no periodic idle wakeups: only called when a network-change event arrives (#580).
async fn quic_ping_within(connection: &quinn::Connection, deadline: Duration) -> bool {
    let mut freshness = remote_quic::PeerFreshness::new(connection);
    let started = tokio::time::Instant::now();
    let retry_at = deadline / 2;
    let mut retried = false;
    remote_quic::probe_liveness(connection);
    tokio::time::timeout(deadline, async {
        let mut check = tokio::time::interval(Duration::from_millis(20));
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if freshness.observe_change(connection) {
                return;
            }
            if !retried && started.elapsed() >= retry_at {
                retried = true;
                remote_quic::probe_liveness(connection);
            }
            check.tick().await;
        }
    })
    .await
    .is_ok()
}

/// Discard any already-buffered network-change events so a fresh dial or a
/// newly verified live link is not immediately interrupted by stale flaps
/// (J1552 P1-3, #580).
fn drain_network_changes(
    net_rx: &mut infraternal_plugin_api::network_change::NetworkChangeReceiver,
) {
    while net_rx.try_recv().is_some() {}
}

/// Watch for host network-change events while a direct link is live (#580).
///
/// On each recovery-triggering event, QUIC sends a liveness probe (with one
/// midpoint retry and an RTT-aware deadline) and drops only if unanswered.
/// Direct TCP has no application-level Ping frame, so it drops immediately on
/// wake or source-address changes and relies on `bound_silence` (`TCP_USER_TIMEOUT`)
/// for unrelated route notices (J1552 P2-6).
async fn watch_link_after_changes(
    link: &Link,
    net_rx: &mut infraternal_plugin_api::network_change::NetworkChangeReceiver,
) {
    loop {
        let event = crate::network_watch::wait_recovery_event(net_rx).await;
        match &link.connected {
            Connected::Quic(connection) => {
                let deadline = quic_ping_deadline(connection.rtt());
                if !quic_ping_within(connection, deadline).await {
                    return;
                }
                drain_network_changes(net_rx);
            }
            Connected::Tcp(_) => {
                if event.kind.source_changed()
                    || matches!(
                        event.kind,
                        infraternal_plugin_api::network_change::NetworkChangeKind::Wake
                    )
                {
                    return;
                }
            }
        }
    }
}

/// Watch for host network-change events while an HTTPS WebSocket link is live
/// (#580). Sends one WebSocket Ping with [`NETWORK_CHANGE_PING_DEADLINE`] on
/// each event and returns only when the server fails to answer.
async fn watch_https_after_changes(
    probe: &crate::remote_websocket::WebSocketProbe,
    net_rx: &mut infraternal_plugin_api::network_change::NetworkChangeReceiver,
) {
    loop {
        crate::network_watch::wait_recovery_change(net_rx).await;
        if !probe.ping_within(NETWORK_CHANGE_PING_DEADLINE).await {
            return;
        }
        drain_network_changes(net_rx);
    }
}

/// The dial drivers belong to a single transport, including losing probes.
struct Link {
    connected: Connected,
    endpoint: Option<quinn::Endpoint>,
    driver: Option<DialRuntime>,
    /// QUIC links only: where the connection's datagrams physically go.
    path: Option<Arc<PathSocket>>,
    address: SocketAddr,
    /// Dialing creates this once; the owning run loop moves it into the session.
    proof: Option<super::ProvedControl>,
    // None is pre-Hello; Some(0) is an authenticated peer without extensions.
    standby: tokio::sync::watch::Sender<Option<u64>>,
}
impl Drop for Link {
    fn drop(&mut self) {
        match &self.connected {
            Connected::Quic(connection) => connection.close(0u32.into(), b""),
            Connected::Tcp(connection) => connection.channel.retire(),
        }
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(0u32.into(), b"");
        }
        self.driver.take();
    }
}
impl Link {
    /// Apply authenticated Hello capabilities before publishing their status.
    /// Selecting enrolled keeps the copy clock idle until mesh traffic resumes.
    fn negotiated(&self, caps: u64) {
        if let Some(path) = &self.path {
            path.set_backup(caps & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP != 0);
        }
        self.standby.send_replace(Some(caps));
    }
    /// The path actually carrying traffic now, which a QUIC link can change.
    fn current(&self) -> (ServerLinkKind, SocketAddr) {
        match self.path.as_ref().map(|path| (path.path(), path.logical())) {
            Some((Path::Mesh(address), _)) => (ServerLinkKind::Mesh, address),
            Some((Path::Enrolled, logical)) => (ServerLinkKind::Fallback, logical),
            // Only the enrolled dial can return TCP; mesh dials require QUIC.
            None => (ServerLinkKind::Fallback, self.address),
        }
    }
}

/// Validate one renewal snapshot; otherwise borrow the original credentials.
/// Root trust, the enrolled address and SAN always belong to the caller.
fn current_credentials(
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
) -> io::Result<Option<remote_tls::Identity>> {
    let refreshed = renewal
        .map(crate::remote_renewal::RenewalIdentity::current)
        .transpose()?;
    if renewal.is_none() {
        crate::remote_renewal::require_current(&identity.identity)?;
    }
    Ok(refreshed)
}

/// Dial the enrolled server address. A mesh dial sends the same connection's
/// datagrams to `address` from the start, so a later return needs no new dial.
async fn connect(
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    address: SocketAddr,
    kind: ServerLinkKind,
    prove: bool,
) -> io::Result<Link> {
    let enrolled_address = identity
        .endpoint
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    let mut refreshed = current_credentials(identity, renewal)?;
    let driver = DialRuntime::new();
    let path = PathSocket::from_udp(
        std::net::UdpSocket::bind(if enrolled_address.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })?,
        enrolled_address,
        driver.runtime().as_ref(),
    )?;
    if kind == ServerLinkKind::Mesh {
        path.use_mesh(address);
    }
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        path.clone(),
        driver.runtime(),
    )?;
    let mut recovery_attempted = false;
    let connected = loop {
        let credentials = refreshed.as_ref().unwrap_or(&identity.identity);
        endpoint
            .set_default_client_config(remote_quic::client_config(credentials, &identity.roots)?);
        let attempt = if kind == ServerLinkKind::Mesh {
            // Mutual TLS keeps the enrolled SAN and identity unchanged. Application
            // proof below completes before any Hello can replace the server actor.
            // The shared dial already owns the five-second handshake deadline.
            super::quic_connect(&endpoint, identity)
                .await
                .map(Connected::Quic)
        } else {
            let tls = remote_tls::client_config(credentials, &identity.roots)?;
            dial_preferred(&endpoint, identity, &tls).await
        };
        match attempt {
            Ok(connection) => break connection,
            Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied
                    && !recovery_attempted
                    && let Some(renewal) = renewal =>
            {
                recovery_attempted = true;
                if let Err(recovery) = renewal
                    .recover(enrolled_address, &identity.server_name)
                    .await
                {
                    return Err(if is_retired(&recovery) {
                        recovery
                    } else {
                        error
                    });
                }
                refreshed = current_credentials(identity, Some(renewal))?;
            }
            Err(error) => return Err(error),
        }
    };
    let (endpoint, driver, path) = if matches!(&connected, Connected::Tcp(_)) {
        drop(endpoint);
        drop(driver);
        (None, None, None)
    } else {
        (Some(endpoint), Some(driver), Some(path))
    };
    let mut link = Link {
        connected,
        endpoint,
        driver,
        path,
        address,
        proof: None,
        standby: tokio::sync::watch::channel(None).0,
    };
    if prove {
        // Only QUIC mesh candidates need pre-admission control proof. TCP
        // is the enrolled fallback and uses the common raw control adapter.
        let Connected::Quic(connection) = &link.connected else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let proof = tokio::time::timeout(PROBE_TIMEOUT, async {
            let (send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
            let control = crate::remote_native::NativeChannel::control(send, receive)?;
            let mut receive = crate::transport::Receive::default();
            prove_channel(&control, &mut receive).await?;
            Ok::<_, io::Error>(super::ProvedControl { control, receive })
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        link.proof = Some(proof);
    }
    Ok(link)
}

/// Whether the server refused this host's TLS identity, directly or as a QUIC TLS alert under a stream error.
/// Only that refusal falls back to the pending predecessor identity.
fn identity_admission_refused(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    let Some(source) = error.get_ref() else {
        return false;
    };
    if let Some(connection) = source.downcast_ref::<quinn::ConnectionError>() {
        return connection_refused_by_tls(connection);
    }
    if let Some(read) = source.downcast_ref::<quinn::ReadError>() {
        return matches!(read, quinn::ReadError::ConnectionLost(error) if connection_refused_by_tls(error));
    }
    if let Some(write) = source.downcast_ref::<quinn::WriteError>() {
        return matches!(write, quinn::WriteError::ConnectionLost(error) if connection_refused_by_tls(error));
    }
    source
        .downcast_ref::<io::Error>()
        .is_some_and(identity_admission_refused)
}

/// Whether a QUIC connection ended with a TLS alert code.
fn connection_refused_by_tls(error: &quinn::ConnectionError) -> bool {
    match error {
        quinn::ConnectionError::TransportError(error) => is_tls_crypto_error(error.code),
        quinn::ConnectionError::ConnectionClosed(error) => is_tls_crypto_error(error.error_code),
        _ => false,
    }
}

/// QUIC reserves 0x100–0x1ff for TLS alert codes; other close codes can be
/// network, application, or protocol failures and must not trigger identity fallback.
fn is_tls_crypto_error(code: quinn::TransportErrorCode) -> bool {
    (0x100..0x200).contains(&u64::from(code))
}

/// Retry a refused candidate once with its durable predecessor, without demoting it.
async fn connect_with_predecessor_fallback(
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    address: SocketAddr,
    kind: ServerLinkKind,
    prove: bool,
) -> io::Result<Link> {
    match connect(identity, renewal, address, kind, prove).await {
        Ok(link) => Ok(link),
        Err(candidate_error) if identity_admission_refused(&candidate_error) => {
            let Some(renewal) = renewal else {
                return Err(candidate_error);
            };
            let Some(predecessor) = renewal.predecessor_for()? else {
                return Err(candidate_error);
            };
            let predecessor_identity = RemoteIdentity {
                host_id: identity.host_id,
                identity: predecessor,
                roots: identity.roots.clone(),
                endpoint: identity.endpoint,
                server_name: identity.server_name.clone(),
                public_origin: identity.public_origin.clone(),
                https_root: identity.https_root.clone(),
                https_system_roots: identity.https_system_roots,
                execution_uid: identity.execution_uid,
                // The same enrollment: one floor, whichever host key dials.
                server_leaf: identity.server_leaf.clone(),
            };
            connect(&predecessor_identity, None, address, kind, prove).await
        }
        Err(error) => Err(error),
    }
}

/// Prove reachability on a candidate control stream and retain a final refusal.
async fn prove_channel<C: Channel>(
    channel: &C,
    receive: &mut crate::transport::Receive,
) -> io::Result<()> {
    let nonce = u64::from_le_bytes(
        uuid::Uuid::new_v4().as_bytes()[..8]
            .try_into()
            .map_err(io::Error::other)?,
    );
    crate::transport::Transmit::default()
        .send(
            channel,
            0,
            &infraternal_protocol::Frame::Ping { nonce, sent_us: 0 },
        )
        .await?;
    let response = receive.next(channel).await?;
    check_retirement(response.stream_id, &response.frame)?;
    if response.stream_id != 0
        || response.frame != (infraternal_protocol::Frame::Pong { nonce, sent_us: 0 })
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// Publish the current direct path and clear any notice from the former HTTPS carrier.
fn report(
    registry: &crate::plugin_control::Registry,
    link: Option<&Link>,
    reason: ServerLinkReason,
) {
    let current = link.map(Link::current);
    registry.set_server_link(ServerLink {
        kind: current.map_or(ServerLinkKind::Disconnected, |(kind, _)| kind),
        endpoint: current.map(|(_, address)| address),
        source_port: link.and_then(|link| link.path.as_ref()).and_then(|path| {
            use quinn::AsyncUdpSocket as _;
            path.local_addr().ok().map(|address| address.port())
        }),
        https_notice: None,
        reason,
    });
}

async fn session(
    link: &Link,
    identity: &RemoteIdentity,
    state: PathBuf,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: crate::plugin_control::Registry,
    proof: Option<super::ProvedControl>,
) -> io::Result<()> {
    match &link.connected {
        Connected::Quic(connection) => {
            quic_session_on(
                connection.clone(),
                identity,
                state,
                renewal,
                registry,
                proof,
                |caps| link.negotiated(caps),
            )
            .await
        }
        Connected::Tcp(connection) => {
            // Both remote transports use this one concrete control adapter,
            // sharing the daemon/relay code without decoding raw TCP twice.
            let channel = super::ControlChannel::Tcp(&connection.channel);
            daemon::run_authenticated_with_plugins(
                &channel,
                state,
                identity.execution_uid,
                renewal,
                registry,
            )
            .await
        }
    }
}

/// Wait until the current path answers: a datagram from that exact address,
/// then newly authenticated traffic. Returns false at the deadline.
pub(super) async fn answered(
    connection: &quinn::Connection,
    path: &PathSocket,
    since: tokio::time::Instant,
    mesh: bool,
) -> bool {
    let Ok(_epoch) = path.proof_epoch(connection) else {
        return false;
    };
    let deadline = connection
        .rtt()
        .saturating_mul(2)
        .min(Duration::from_secs(3))
        + SWITCH_MARGIN;
    // Routing and encrypted replay already changed synchronously. A missing
    // early enrolled ACK must not destroy the writer-bearing connection before
    // QUIC can recover lost packets. The longer proof guard adds no wait when
    // the enrolled path answers, while still bounding recovery to TCP if both
    // UDP paths are unavailable.
    let deadline = if mesh {
        deadline
    } else {
        deadline.max(Duration::from_secs(1))
    };
    tokio::time::timeout(deadline, async {
        // A candidate's first encrypted packet can precede the leased listener
        // or be lost during the kernel handshake. DATAGRAM probes are fresh,
        // ack-eliciting traffic; they do not wait for QUIC's loss timer and do
        // not replay application input. The clock is owned by this proof only.
        let mut probes = tokio::time::interval(BACKUP_PROBE_INTERVAL);
        probes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let heard = if mesh { path.heard_since(since.into_std()) } else { path.enrolled_heard_since(since.into_std()) };
            if path.path_authenticated_since(since.into_std(), mesh) {
                return;
            }
            tokio::select! {
                _ = probes.tick() => {
                    // Retransmit the outstanding sequence; a new sequence
                    // must not overtake its response on a WAN.
                    let _ = path.send_path_proof(mesh);
                    remote_quic::probe_liveness(connection);
                },
                () = path.mesh_heard(since.into_std()), if mesh && !heard => {},
                () = tokio::time::sleep(Duration::from_millis(if heard || !mesh { 1 } else { 5 })) => {},
            }
        }
    })
    .await
    .is_ok()
}

/// Return in place to the enrolled address, resending bounded recent ciphertext.
async fn to_enrolled(
    link: &Link,
    registry: &crate::plugin_control::Registry,
    reason: ServerLinkReason,
) -> bool {
    let (Connected::Quic(connection), Some(path)) = (&link.connected, link.path.as_ref()) else {
        return false;
    };
    let since = tokio::time::Instant::now();
    path.use_enrolled();
    // Status describes the selected physical path. Its proof continues on the
    // same connection, without hiding the completed route change for another RTT.
    report(registry, Some(link), reason);
    remote_quic::probe_liveness(connection);
    answered(connection, path, since, false).await
}

/// How a controlled server path ended or changed transport.
enum Steered {
    /// The session or its transport ended; the caller reconnects.
    Ended,
    /// A host network-change or wake event requires dropping the old link and
    /// redialing immediately without waiting for transport timers (#580).
    NetworkChanged,
    /// The server marked the installation permanently retired.
    Retired(io::Error),
    /// A TCP link was replaced by a separately proven QUIC link.
    Replaced(Box<Link>, ServerLinkReason),
}

impl Steered {
    /// Retain a final retirement signal when the selected session returns.
    fn ended(result: io::Result<()>) -> Self {
        match result {
            Err(error) if is_retired(&error) => Self::Retired(error),
            _ => Self::Ended,
        }
    }
}

/// A late mesh reply wakes a fresh authenticated proof rather than waiting for
/// retry backoff. This routing hint neither changes the path nor admits a peer.
async fn retry_path(path: &PathSocket, deadline: tokio::time::Instant, since: std::time::Instant) {
    tokio::select! {
        () = tokio::time::sleep_until(deadline) => {},
        () = path.mesh_heard(since) => {},
    }
}

/// Candidate proof is separate from proven-path interruption. Backed discovery
/// retains its physical mesh sends and bounded history across failed epochs.
#[derive(PartialEq, Eq)]
enum Candidate {
    Proven,
    Refused,
    Unreachable,
}

async fn candidate(
    connection: &quinn::Connection,
    path: &PathSocket,
    proposals: &mut tokio::sync::watch::Receiver<Option<std::net::IpAddr>>,
    capabilities: &mut tokio::sync::watch::Receiver<Option<u64>>,
) -> Candidate {
    // This observer outlives individual mesh proof epochs. Resetting it with
    // every unanswered candidate would strand both-dead UDP until QUIC expiry.
    let mut alive = remote_quic::PeerFreshness::new(connection);
    loop {
        let caps = (*capabilities.borrow_and_update()).unwrap_or_default();
        if caps & infraternal_plugin_api::channel::REMOTE_PATH_PROOF == 0 {
            return Candidate::Refused;
        }
        let mut backed = caps & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP != 0;
        let proof = answered(connection, path, tokio::time::Instant::now(), true);
        tokio::pin!(proof);
        let moved = loop {
            tokio::select! {
                _ = proposals.changed() => return Candidate::Refused,
                changed = capabilities.changed() => {
                    if changed.is_err() {
                        return Candidate::Refused;
                    }
                    let caps = (*capabilities.borrow_and_update()).unwrap_or_default();
                    let next = caps & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP != 0;
                    if caps & infraternal_plugin_api::channel::REMOTE_PATH_PROOF == 0
                        || (backed && !next) {
                        return Candidate::Refused;
                    }
                    backed = next;
                }
                moved = &mut proof => break moved,
            }
        };
        if moved {
            // A reply and capability withdrawal can become ready together.
            // Admission follows the current contract, regardless of select order.
            let caps = (*capabilities.borrow_and_update()).unwrap_or_default();
            if caps & infraternal_plugin_api::channel::REMOTE_PATH_PROOF == 0
                || (backed && caps & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP == 0)
            {
                return Candidate::Refused;
            }
            return Candidate::Proven;
        }
        if (*capabilities.borrow_and_update()).unwrap_or_default()
            & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP
            == 0
        {
            return Candidate::Refused;
        }
        if alive.silence(connection) >= PROBE_TIMEOUT {
            return Candidate::Unreachable;
        }
        // Keep copies and ciphertext history intact. A new answered epoch
        // requires a fresh tuple-bound response and keeps probing on its
        // existing clock; an old reply cannot become proof through elapsed time.
    }
}

/// Drive one QUIC link: move it between paths in place until its session ends.
async fn steer(
    link: &Link,
    identity: &RemoteIdentity,
    registry: &crate::plugin_control::Registry,
    cooling: bool,
    reason: &mut ServerLinkReason,
    mut active: std::pin::Pin<&mut impl std::future::Future<Output = io::Result<()>>>,
) -> Steered {
    let Some(enrolled_address) = identity.endpoint else {
        return Steered::Ended;
    };
    let (Connected::Quic(connection), Some(path)) = (&link.connected, link.path.as_ref()) else {
        return Steered::Ended;
    };
    let mut proposals = registry.server_paths();
    let mut capabilities = link.standby.subscribe();
    let mut retry = Duration::from_secs(1);
    let mut not_before = tokio::time::Instant::now() + if cooling { retry } else { Duration::ZERO };
    let mut retry_since = std::time::Instant::now();
    loop {
        let proposed =
            (*proposals.borrow_and_update()).map(|ip| SocketAddr::new(ip, enrolled_address.port()));
        let Some(caps) = *capabilities.borrow_and_update() else {
            // A retained mesh dial is already authenticated, but its active
            // session must consume Hello before missing bits mean refusal.
            tokio::select! {
                result = &mut active => return Steered::ended(result),
                changed = capabilities.changed() => if changed.is_err() { return Steered::Ended },
                changed = proposals.changed() => if changed.is_err() { return Steered::Ended },
            }
            continue;
        };
        let supports_proof = caps & infraternal_plugin_api::channel::REMOTE_PATH_PROOF != 0;
        match path.path() {
            Path::Enrolled => {
                let Some(mesh) = proposed.filter(|_| supports_proof) else {
                    tokio::select! {
                        result = &mut active => return Steered::ended(result),
                        changed = proposals.changed() => if changed.is_err() { return Steered::Ended },
                        changed = capabilities.changed() => if changed.is_err() { return Steered::Ended },
                    }
                    continue;
                };
                tokio::select! {
                    result = &mut active => return Steered::ended(result),
                    changed = proposals.changed() => {
                        if changed.is_err() { return Steered::Ended }
                        continue;
                    }
                    () = retry_path(path, not_before, retry_since) => {}
                }
                path.use_mesh(mesh);
                path.set_backup(
                    (*capabilities.borrow_and_update()).unwrap_or_default()
                        & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP
                        != 0,
                );
                remote_quic::probe_liveness(connection);
                let moved = tokio::select! {
                    result = &mut active => return Steered::ended(result),
                    moved = candidate(connection, path, &mut proposals, &mut capabilities) => moved,
                };
                let latest = *proposals.borrow_and_update();
                if moved == Candidate::Proven && latest == Some(mesh.ip()) {
                    retry = Duration::from_secs(1);
                    *reason = ServerLinkReason::MeshProven;
                } else {
                    // Legacy refusal and cancelled intent return synchronously;
                    // healthy backed discovery never selects this enrolled-only
                    // gap. Only independent silence can expire both UDP paths.
                    *reason = if latest.is_none() {
                        ServerLinkReason::MeshDisabled
                    } else {
                        ServerLinkReason::MeshRefused
                    };
                    retry_since = std::time::Instant::now();
                    not_before = tokio::time::Instant::now() + PROBE_TIMEOUT;
                    // One return future owns the same replay/status/proof in
                    // both cases. Only legacy refusal may stop waiting on a hint;
                    // both-dead recovery must finish this proof before redialing.
                    let returned = tokio::select! {
                        biased;
                        result = &mut active => return Steered::ended(result),
                        returned = to_enrolled(link, registry, *reason) => returned,
                        () = retry_path(path, not_before, retry_since),
                            if moved != Candidate::Unreachable => true,
                    };
                    if moved == Candidate::Unreachable && !returned {
                        return Steered::Ended;
                    }
                    if latest.is_none() {
                        path.forget_mesh();
                    }
                    let backed = (*capabilities.borrow_and_update()).unwrap_or_default()
                        & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP
                        != 0;
                    not_before = tokio::time::Instant::now();
                    if !backed && latest == Some(mesh.ip()) {
                        not_before += retry;
                        retry = (retry * 2).min(Duration::from_secs(30));
                    }
                }
                report(registry, Some(link), *reason);
            }
            Path::Mesh(current) => {
                let backup = (*capabilities.borrow_and_update()).unwrap_or_default()
                    & infraternal_plugin_api::channel::REMOTE_PATH_BACKUP
                    != 0;
                path.set_backup(backup);
                let (interval, margin) = if backup {
                    (BACKUP_PROBE_INTERVAL, BACKUP_PROBE_MARGIN)
                } else {
                    (MESH_PROBE_INTERVAL, MESH_PROBE_MARGIN)
                };
                if supports_proof
                    && proposed.is_some_and(|proposed| {
                        proposed.ip().to_canonical() == current.ip().to_canonical()
                    })
                {
                    let interrupted = tokio::select! {
                        result = &mut active => return Steered::ended(result),
                        changed = proposals.changed() => {
                            if changed.is_err() { return Steered::Ended }
                            false
                        }
                        changed = capabilities.changed() => {
                            if changed.is_err() { return Steered::Ended }
                            false
                        }
                        result = remote_quic::path_interrupted(connection, path, interval, margin) => result.is_err(),
                    };
                    if !interrupted {
                        continue;
                    }
                }
                // A component edit and an interruption deadline can become
                // ready in the same poll. The latest proposal owns the reason,
                // even when select chose the deadline instead of the edit.
                let proposed = (*proposals.borrow_and_update())
                    .map(|ip| SocketAddr::new(ip, enrolled_address.port()));
                *reason = if proposed.is_none() {
                    ServerLinkReason::MeshDisabled
                } else {
                    ServerLinkReason::MeshInterrupted
                };
                if proposed.is_some_and(|proposed| {
                    proposed.ip().to_canonical() == current.ip().to_canonical()
                }) {
                    not_before = tokio::time::Instant::now() + retry;
                    retry = (retry * 2).min(Duration::from_secs(30));
                } else {
                    not_before = tokio::time::Instant::now();
                }
                retry_since = std::time::Instant::now();
                let returned = tokio::select! {
                    result = &mut active => return Steered::ended(result),
                    returned = to_enrolled(link, registry, *reason) => returned,
                };
                if proposed.is_none() {
                    path.forget_mesh();
                }
                report(registry, Some(link), *reason);
                if !returned {
                    // The enrolled address is not answering either (for example
                    // UDP is blocked there). End this session; the caller's dial
                    // race, including TCP, owns recovery.
                    return Steered::Ended;
                }
            }
        }
    }
}

/// A TCP link cannot move below its transport. A separately proven QUIC link
/// to the mesh address replaces it; a failed candidate leaves the session live.
async fn replacement(
    live: &Link,
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: &crate::plugin_control::Registry,
    cooling: bool,
) -> io::Result<(Link, ServerLinkReason)> {
    let enrolled_address = identity
        .endpoint
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    let mut paths = registry.server_paths();
    let mut retry = Duration::from_secs(1);
    if cooling {
        tokio::time::sleep(retry).await;
    }
    loop {
        let Some(ip) = *paths.borrow_and_update() else {
            paths
                .changed()
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            retry = Duration::from_secs(1);
            continue;
        };
        let destination = SocketAddr::new(ip, enrolled_address.port());
        // A changed preference cancels only this candidate's owned socket. In
        // particular, an explicit component down cannot leave a probe running.
        tokio::select! {
            result = connect(identity, renewal, destination, ServerLinkKind::Mesh, true) => {
                match result {
                    Ok(link) => return Ok((link, ServerLinkReason::MeshProven)),
                    Err(error) if is_retired(&error) => return Err(error),
                    Err(_) => {}
                }
                report(registry, Some(live), ServerLinkReason::MeshRefused);
            }
            changed = paths.changed() => {
                changed.map_err(|_| io::ErrorKind::BrokenPipe)?;
                continue;
            }
        }
        tokio::select! {
            () = tokio::time::sleep(retry) => {},
            changed = paths.changed() => { changed.map_err(|_| io::ErrorKind::BrokenPipe)?; },
        }
        retry = (retry * 2).min(MAX_BACKOFF);
    }
}

/// Run a TCP link's session while a QUIC mesh candidate is proven beside it.
async fn replace_tcp(
    link: &Link,
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: &crate::plugin_control::Registry,
    cooling: bool,
    active: std::pin::Pin<&mut impl std::future::Future<Output = io::Result<()>>>,
) -> Steered {
    let replacing = replacement(link, identity, renewal, registry, cooling);
    tokio::select! {
        result = replacing => match result {
            Ok((next, why)) => Steered::Replaced(Box::new(next), why),
            Err(error) => Steered::ended(Err(error)),
        },
        result = active => Steered::ended(result),
    }
}

/// A component down retains its meaning when transport closure wins its race.
fn interruption_reason(
    registry: &crate::plugin_control::Registry,
    was: ServerLinkKind,
    reason: ServerLinkReason,
) -> ServerLinkReason {
    if was != ServerLinkKind::Mesh
        && !matches!(
            reason,
            ServerLinkReason::MeshInterrupted | ServerLinkReason::MeshDisabled
        )
    {
        return ServerLinkReason::Connecting;
    }
    if registry.server_paths().borrow().is_none() {
        ServerLinkReason::MeshDisabled
    } else {
        ServerLinkReason::MeshInterrupted
    }
}

/// Keeps enrolled fallback available, moving only after authenticated path proof.
/// Existing durable shim offsets make transport replacement independent of leg A.
/// Retained applied intent can reconnect even when the enrollment port is unavailable.
/// Fresh nodes have no proposal and use the unchanged enrollment dial race.
async fn available(
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: &crate::plugin_control::Registry,
    force_fallback: bool,
) -> io::Result<Link> {
    let enrolled_address = identity
        .endpoint
        .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
    let mut paths = registry.server_paths();
    let proposed = *paths.borrow_and_update();
    let Some(ip) = proposed.filter(|_| !force_fallback) else {
        return connect_with_predecessor_fallback(
            identity,
            renewal,
            enrolled_address,
            ServerLinkKind::Fallback,
            false,
        )
        .await;
    };
    let mesh = connect_with_predecessor_fallback(
        identity,
        renewal,
        SocketAddr::new(ip, enrolled_address.port()),
        ServerLinkKind::Mesh,
        true,
    );
    let fallback = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        connect_with_predecessor_fallback(
            identity,
            renewal,
            enrolled_address,
            ServerLinkKind::Fallback,
            false,
        )
        .await
    };
    tokio::pin!(mesh, fallback);
    tokio::select! {
        result = &mut mesh => match result {
            Err(error) if !is_retired(&error) => fallback.await,
            result => result,
        },
        result = &mut fallback => match result {
            Err(error) if !is_retired(&error) => mesh.await,
            result => result,
        },
        _ = paths.changed() => Err(io::ErrorKind::Interrupted.into()),
    }
}

/// Keep pinned-session retirement and reconnect accounting in the same owning scope.
pub(super) async fn run(
    identity: &RemoteIdentity,
    state: PathBuf,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: crate::plugin_control::Registry,
    connected: tokio::sync::watch::Sender<bool>,
    network_changes: infraternal_plugin_api::network_change::NetworkChanges,
) -> io::Result<()> {
    Box::pin(run_observed(
        identity,
        state,
        renewal,
        registry,
        connected,
        network_changes,
        #[cfg(any(test, feature = "native-streams"))]
        None,
    ))
    .await
}

/// Keeps the host's link to the server up for as long as the agent runs.
///
/// With no direct QUIC endpoint it links over the public HTTPS origin and moves
/// onto the server's mesh address whenever that answers ([`mesh_move`], #1086). With one,
/// it dials QUIC first (moving onto mesh paths when proposed). A dial that fails,
/// or stays silent for 200 ms, gets an HTTPS session beside it, and the direct
/// dial keeps its say: it takes the link over when it answers, so the server port
/// stays optional (D196, D291, #146, #580).
/// # Errors
/// Returns permanent retirement or a local failure that the outer supervisor must handle.
// One supervisor loop owns path selection, proof and the optional failure
// observer; splitting it would pass the same retained link state around.
pub(super) async fn run_observed(
    identity: &RemoteIdentity,
    state: PathBuf,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: crate::plugin_control::Registry,
    connected: tokio::sync::watch::Sender<bool>,
    network_changes: infraternal_plugin_api::network_change::NetworkChanges,
    #[cfg(any(test, feature = "native-streams"))] observer: Option<&super::FailureObserver<'_>>,
) -> io::Result<()> {
    if identity.endpoint.is_none() {
        return Box::pin(mesh_move::run(
            identity,
            &state,
            renewal,
            &registry,
            &connected,
            &network_changes,
        ))
        .await;
    }
    // No preference is valid; an error means the local worker is unavailable.
    // The retry owner replaces only a terminated worker before reconnecting.
    registry
        .initialize_paths()
        .await
        .map_err(|_| io::ErrorKind::Other)?;
    let mut net_rx = network_changes.subscribe();
    let mut live = None;
    let mut force_fallback = false;
    let mut reason = ServerLinkReason::MeshUnavailable;
    let mut backoff = Duration::from_millis(200);
    let mut cooling = false;
    // One line per minute at most, so a flapping link cannot flood the agent log.
    let notes = LinkNotes::new();
    let https_notes = https_link_notes();
    loop {
        let attempt_started = tokio::time::Instant::now();
        // Reconnection itself never waits for a failed mesh probe. Once the
        // fallback is healthy, moves run on the live connection itself.
        let mut link = if let Some(link) = live.take() {
            link
        } else {
            let attempt_gen = network_changes.generation();
            // A direct dial that stays silent does not hold the HTTPS link back (#580).
            let direct = || available(identity, renewal, &registry, force_fallback);
            let https = identity.public_origin.is_some().then(|| {
                let state = &state;
                let registry = &registry;
                let connected = &connected;
                let https_notes = &https_notes;
                let network_changes = &network_changes;
                async move {
                    // Subscribe when HTTPS actually starts (after HEAD_START) so a
                    // network-change event from before this dial never cancels it.
                    let mut https_net_rx = network_changes.subscribe();
                    https_once(
                        identity,
                        state,
                        renewal,
                        registry,
                        connected,
                        https_notes,
                        &mut https_net_rx,
                    )
                    .await
                    .map(|outcome| outcome != HttpsOutcome::Unreachable)
                }
            });
            let mut proposals = registry.server_paths();
            proposals.borrow_and_update();
            // Said when the dial fails, also while an HTTPS session carries the link.
            let failed = |error: &io::Error| {
                if let Some(line) = notes.note(attempt_started, || {
                    format!(
                        "Infraternal agent server link refused or unreachable (closed by: server or network, error {:?}, path reason {reason:?}); retrying with bounded backoff",
                        error.kind()
                    )
                }) {
                    infraternal_plugin_api::log_line!("{line}");
                }
            };
            let raced = https_race::race(direct, https, registry.server_paths(), failed);
            let (dialed, tried_https) = match Box::pin(raced).await? {
                https_race::Raced::Direct(dialed) => (dialed, false),
                https_race::Raced::Https(error) => (Err(error), true),
            };
            // Drain any network-change notices that fired during the race so a live
            // link established after the change is not immediately probed for it.
            let raced_across_change = network_changes.generation() != attempt_gen;
            while net_rx.try_recv().is_some() {}
            match dialed {
                Ok(link) => {
                    force_fallback = false;
                    // Available proves only its mesh dial before activation.
                    if link.proof.is_some() {
                        reason = ServerLinkReason::MeshProven;
                    }
                    link
                }
                Err(error) if is_retired(&error) => return Err(error),
                Err(error) => {
                    #[cfg(any(test, feature = "native-streams"))]
                    super::observe_failure(observer, "dial", &error);
                    force_fallback = false;
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    current_credentials(identity, renewal)?;
                    report(&registry, None, reason);
                    // Direct UDP first, 443 beside or after it (D196, D291). A host that
                    // cannot reach the server's QUIC port still links over the
                    // public HTTPS origin. App windows need QUIC lanes: while HTTPS
                    // carries the link the direct dial is tried again, and it takes
                    // over when it answers (#146, #580).
                    if !tried_https
                        && identity.public_origin.is_some()
                        && https_once(
                            identity,
                            &state,
                            renewal,
                            &registry,
                            &connected,
                            &https_notes,
                            &mut net_rx,
                        )
                        .await?
                            == HttpsOutcome::NetworkChanged
                    {
                        backoff = Duration::from_millis(200);
                        continue;
                    }
                    if raced_across_change {
                        backoff = Duration::from_millis(200);
                        continue;
                    }
                    // New proposed paths or host network changes end the pause at once.
                    let pause = retry_delay(backoff, attempt_started.elapsed());
                    tokio::select! {
                        // sleep: the pause before the next attempt at the server.
                        () = tokio::time::sleep(pause) => {
                            backoff = (backoff * 2).min(MAX_BACKOFF);
                        }
                        Ok(()) = proposals.changed() => backoff = Duration::from_millis(200),
                        () = crate::network_watch::wait_recovery_change(&mut net_rx) => {
                            backoff = Duration::from_millis(200);
                        }
                    }
                    continue;
                }
            }
        };
        let started = tokio::time::Instant::now();
        report(&registry, Some(&link), reason);
        connected.send_replace(true);
        // Construct the session once, rather than embedding its large future
        // in both path drivers. Borrowing the same pinned future adds no heap
        // allocation. This scope drops it before the old Link retires; a
        // cancelled partial write is safe only while that Link closes channel.
        let steered = {
            // This loop exclusively owns the Link. Transfer the dial proof
            // before borrowing it for concurrent session and path futures;
            // neither future can consume the control stream a second time.
            let proof = link.proof.take();
            let active = session(
                &link,
                identity,
                state.clone(),
                renewal,
                registry.clone(),
                proof,
            );
            tokio::pin!(active);
            let run_link = async {
                if link.path.is_some() {
                    steer(
                        &link,
                        identity,
                        &registry,
                        cooling,
                        &mut reason,
                        active.as_mut(),
                    )
                    .await
                } else {
                    replace_tcp(
                        &link,
                        identity,
                        renewal,
                        &registry,
                        cooling,
                        active.as_mut(),
                    )
                    .await
                }
            };
            tokio::select! {
                biased;
                steered = run_link => steered,
                () = watch_link_after_changes(&link, &mut net_rx) => Steered::NetworkChanged,
            }
        };
        connected.send_replace(false);
        let (was, _) = link.current();
        match steered {
            Steered::Replaced(next, why) => {
                live = Some(*next);
                reason = why;
                cooling = false;
            }
            Steered::Retired(error) => return Err(error),
            Steered::NetworkChanged => {
                let lasted = started.elapsed();
                reason = interruption_reason(&registry, was, reason);
                if let Some(line) = notes.note(tokio::time::Instant::now(), || {
                    format!(
                        "Infraternal agent server link reset after host network change (link {was:?}, path reason {reason:?}, lasted {} ms); reconnecting",
                        lasted.as_millis()
                    )
                }) {
                    infraternal_plugin_api::log_line!("{line}");
                }
                cooling = false;
                force_fallback = false;
                backoff = Duration::from_millis(200);
                report(&registry, None, reason);
            }
            Steered::Ended => {
                // A transport close can race a component down; the current
                // applied preference owns the reason.
                let lasted = started.elapsed();
                reason = interruption_reason(&registry, was, reason);
                if let Some(line) = notes.note(tokio::time::Instant::now(), || {
                    format!(
                        "Infraternal agent server link closed (closed by: server or network, link {was:?}, path reason {reason:?}, lasted {} ms); reconnecting",
                        lasted.as_millis()
                    )
                }) {
                    infraternal_plugin_api::log_line!("{line}");
                }
                cooling = reason == ServerLinkReason::MeshInterrupted;
                force_fallback = cooling;
                report(&registry, None, reason);
                if was == ServerLinkKind::Fallback {
                    let elapsed = if started.elapsed() > Duration::from_secs(10) {
                        backoff = Duration::from_millis(200);
                        Duration::ZERO
                    } else {
                        attempt_started.elapsed()
                    };
                    tokio::select! {
                        // sleep: bounded retry backoff between fallback reconnects, woken on network change.
                        () = tokio::time::sleep(retry_delay(backoff, elapsed)) => {
                            backoff = (backoff * 2).min(MAX_BACKOFF);
                        }
                        () = crate::network_watch::wait_recovery_change(&mut net_rx) => {
                            backoff = Duration::from_millis(200);
                        }
                    }
                }
            }
        }
        registry.capabilities(0);
        drop(link);
    }
}

/// Outcome of one HTTPS link attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpsOutcome {
    /// A session ran and ended on its own.
    Ended,
    /// The origin could not be reached.
    Unreachable,
    /// A network-change event interrupted the dial or timed out the liveness ping.
    NetworkChanged,
}

/// Keep identities enrolled on the public app origin on the 443 fallback path [196,291].
/// Mesh selection is deliberately separate; this link proves D168 key possession at the app.
async fn run_https(
    identity: &RemoteIdentity,
    state: &std::path::Path,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: &crate::plugin_control::Registry,
    connected: &tokio::sync::watch::Sender<bool>,
    network_changes: &infraternal_plugin_api::network_change::NetworkChanges,
) -> io::Result<()> {
    let mut net_rx = network_changes.subscribe();
    let mut backoff = Duration::from_millis(200);
    let notes = https_link_notes();
    // The leaf whose refusal-driven recovery last reached the server, and when.
    let mut refused_leaf = None;
    loop {
        let started = tokio::time::Instant::now();
        match https_once(
            identity,
            state,
            renewal,
            registry,
            connected,
            &notes,
            &mut net_rx,
        )
        .await?
        {
            HttpsOutcome::NetworkChanged => {
                registry.capabilities(0);
                backoff = Duration::from_millis(200);
                continue;
            }
            HttpsOutcome::Ended => {
                if started.elapsed() >= Duration::from_secs(10) {
                    backoff = Duration::from_millis(200);
                }
            }
            HttpsOutcome::Unreachable => {}
        }
        recover_refused_leaf(identity, renewal, &mut refused_leaf).await?;
        tokio::select! {
            // sleep: bounded retry backoff between HTTPS reconnects, woken on network change.
            () = tokio::time::sleep(retry_delay(backoff, started.elapsed())) => {
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            () = crate::network_watch::wait_recovery_change(&mut net_rx) => {
                backoff = Duration::from_millis(200);
            }
        }
    }
}

/// Whether this device's clock says its current leaf has expired. The clock is
/// only a hint: the server's answer to recovery decides.
fn host_clock_expired(renewal: &crate::remote_renewal::RenewalIdentity) -> bool {
    renewal.current().is_ok_and(|current| {
        crate::remote_renewal::require_current(&current)
            .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
    })
}

/// How long the web-port link loop waits before it tries a refused-leaf
/// recovery again for the same leaf. The server says "not yet" until its own
/// clock passes the leaf's end, so one attempt per leaf is not enough for a
/// device whose clock runs behind; one every twelve minutes costs at most two
/// signed requests per interval against the host's budget of twelve a minute,
/// and recovers within one interval of the server's expiry (#1053).
const REFUSED_LEAF_RETRY: Duration = Duration::from_mins(12);

/// The leaf whose refused-leaf recovery last reached the server's recovery
/// service, and when.
struct RefusedLeaf {
    /// SHA-256 of the leaf's certificate.
    fingerprint: Vec<u8>,
    /// When that recovery ran.
    at: tokio::time::Instant,
}

/// Try recovery for a leaf the server may already call expired, after a
/// web-port link attempt failed or ended.
///
/// The check before each dial ([`host_clock_expired`]) trusts this device's
/// clock. A device whose clock runs behind the server's (a VM restored from a
/// snapshot before its clock syncs, say) still calls its leaf current while
/// the server refuses it, and on the web port that refusal is only a failed or
/// ended link: it never reaches the recovery that follows a refused direct
/// dial (#1053). So when this device gives its leaf less than a day, recover
/// for that leaf, at most once per [`REFUSED_LEAF_RETRY`]. `tried` holds the
/// last leaf whose recovery reached the server's recovery service (see
/// [`counts_as_tried`]), so a link that fails for any other reason costs at
/// most one recovery exchange per leaf and interval; one that never reached
/// the service (no network, a captive portal's certificate) may run again at
/// the loop's pace. Only a retirement answer is an error.
async fn recover_refused_leaf(
    identity: &RemoteIdentity,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    tried: &mut Option<RefusedLeaf>,
) -> io::Result<()> {
    let Some(renewal) = renewal else {
        return Ok(());
    };
    let Ok(current) = renewal.current() else {
        return Ok(());
    };
    if !in_last_day(&current) {
        return Ok(());
    }
    let Ok(fingerprint) = current
        .certificate
        .digest(openssl::hash::MessageDigest::sha256())
    else {
        return Ok(());
    };
    let now = tokio::time::Instant::now();
    if !refused_leaf_due(tried.as_ref(), &fingerprint, now) {
        return Ok(());
    }
    let result = super::recover_tracked(identity, renewal).await;
    if counts_as_tried(&result) {
        *tried = Some(RefusedLeaf {
            fingerprint: fingerprint.to_vec(),
            at: now,
        });
    }
    match result {
        Err(failure) if is_retired(&failure.error) => Err(failure.error),
        _ => Ok(()),
    }
}

/// Whether a refused-leaf recovery may run for the leaf `fingerprint` at
/// `now`: no earlier attempt for this leaf reached the server, or the last one
/// did at least [`REFUSED_LEAF_RETRY`] ago.
fn refused_leaf_due(
    tried: Option<&RefusedLeaf>,
    fingerprint: &[u8],
    now: tokio::time::Instant,
) -> bool {
    tried.is_none_or(|tried| {
        tried.fingerprint != fingerprint
            || now.saturating_duration_since(tried.at) >= REFUSED_LEAF_RETRY
    })
}

/// Whether a refused-leaf recovery's result spends this leaf's attempt for
/// the interval: a recovered leaf, or a denial from inside the web port's
/// recovery exchange. A failure before the exchange (the public HTTPS
/// certificate, the dial, the upgrade) or a network error inside it does not.
fn counts_as_tried(result: &Result<(), super::RecoveryFailure>) -> bool {
    match result {
        Ok(()) => true,
        Err(failure) => failure.reached && failure.error.kind() == io::ErrorKind::PermissionDenied,
    }
}

/// Whether this device's clock calls `current` valid, with less than a day left.
fn in_last_day(current: &remote_tls::Identity) -> bool {
    crate::remote_renewal::require_current(current).is_ok()
        && openssl::asn1::Asn1Time::days_from_now(1)
            .is_ok_and(|day| current.certificate.not_after() <= day.as_ref())
}

/// HTTPS keeps a separate log window so a direct dial refusal cannot hide its advice.
fn https_link_notes() -> LinkNotes {
    LinkNotes::with_summary("Infraternal agent HTTPS server link", "closes or refusals")
}

/// Marks the server link down when the HTTPS session that carried it ends.
struct Carrying<'a> {
    /// Where the link and what it offers are reported.
    registry: &'a crate::plugin_control::Registry,
    /// Whether a server link is up.
    connected: &'a tokio::sync::watch::Sender<bool>,
    /// What to report once the session has ended.
    disconnected: ServerLink,
}

impl Drop for Carrying<'_> {
    fn drop(&mut self) {
        self.connected.send_replace(false);
        self.registry.set_server_link(self.disconnected.clone());
        // What the HTTPS session could do says nothing about the next link.
        self.registry.capabilities(0);
    }
}

/// One link over the public HTTPS origin, from dial to close.
///
/// Expired or unusable credentials and authenticated retirement are errors.
/// The link always ends reported as disconnected.
async fn https_once(
    identity: &RemoteIdentity,
    state: &std::path::Path,
    renewal: Option<&crate::remote_renewal::RenewalIdentity>,
    registry: &crate::plugin_control::Registry,
    connected: &tokio::sync::watch::Sender<bool>,
    notes: &LinkNotes,
    net_rx: &mut infraternal_plugin_api::network_change::NetworkChangeReceiver,
) -> io::Result<HttpsOutcome> {
    let public_origin = identity
        .public_origin
        .as_deref()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let started = tokio::time::Instant::now();
    let disconnected = ServerLink {
        kind: ServerLinkKind::Disconnected,
        endpoint: None,
        source_port: None,
        https_notice: None,
        reason: ServerLinkReason::MeshUnavailable,
    };
    // A leaf that expired while this loop kept retrying (a device asleep or offline for
    // days) recovers here, through the same web port, before it is offered again
    // (D237 Q17e, #1053). Only a retirement answer ends the loop.
    if let Some(renewal) = renewal
        && host_clock_expired(renewal)
        && let Err(error) = super::recover_certificate(identity, renewal).await
        && is_retired(&error)
    {
        registry.set_server_link(disconnected.clone());
        return Err(error);
    }
    let credentials = match current_credentials(identity, renewal) {
        Ok(refreshed) => refreshed,
        Err(error) => {
            registry.set_server_link(disconnected.clone());
            return Err(error);
        }
    };
    let credentials = credentials.as_ref().unwrap_or(&identity.identity);
    // The HTTPS link runs leg-B mutual TLS inside its WebSocket, so the
    // server is trusted exactly as on the direct dials (#559).
    let trust = crate::remote_websocket::ServerTrust {
        roots: &identity.roots,
        server_name: &identity.server_name,
        floor: &identity.server_leaf,
    };
    // Drop any stale flaps queued before this dial attempt so they cannot
    // immediately abort a fresh dial in a zero-delay spin (J1552 P1-3).
    drain_network_changes(net_rx);
    let dial = tokio::select! {
        biased;
        res = crate::remote_websocket::connect_probed(
            public_origin,
            credentials,
            identity.https_root.as_ref(),
            identity.https_system_roots,
            &trust,
        ) => Some(res),
        () = crate::network_watch::wait_recovery_change(net_rx) => None,
    };
    let Some(dial_result) = dial else {
        registry.set_server_link(disconnected);
        return Ok(HttpsOutcome::NetworkChanged);
    };
    let (channel, probe, https_notice) = match dial_result {
        Ok(connected) => connected,
        Err(error) => {
            if let Some(line) = notes.note(started, || {
                // Every message on this path is a fixed string with no
                // certificate or key detail, so it is safe to log and says
                // why the server was refused.
                format!(
                    "Infraternal agent HTTPS server link refused or unreachable (error {:?}: {error}); retrying",
                    error.kind()
                )
            }) {
                infraternal_plugin_api::log_line!("{line}");
            }
            registry.set_server_link(disconnected.clone());
            return Ok(HttpsOutcome::Unreachable);
        }
    };
    // Reported as down again however this ends, also when a direct link that answered in
    // the meantime drops the session.
    let carrying = Carrying {
        registry,
        connected,
        disconnected,
    };
    registry.set_server_link(ServerLink {
        kind: ServerLinkKind::Fallback,
        endpoint: None,
        source_port: None,
        https_notice: https_notice.map(str::to_owned),
        reason: ServerLinkReason::MeshUnavailable,
    });
    connected.send_replace(true);
    // The same channel type and adapter as the direct TCP fallback, so both
    // share one compiled control loop. On network-change events, send one
    // WebSocket ping with a short deadline and drop the link if unanswered (#580).
    let control = super::ControlChannel::Tcp(&channel);
    let active = tokio::select! {
        biased;
        res = daemon::run_authenticated_with_plugins(
            &control,
            state.to_path_buf(),
            identity.execution_uid,
            renewal,
            registry.clone(),
        ) => Some(res),
        () = watch_https_after_changes(&probe, net_rx) => None,
    };
    channel.retire();
    drop(carrying);
    let Some(active) = active else {
        if let Some(line) = notes.note(started, || {
            "Infraternal agent HTTPS server link unanswered after host network change; reconnecting"
                .to_owned()
        }) {
            infraternal_plugin_api::log_line!("{line}");
        }
        return Ok(HttpsOutcome::NetworkChanged);
    };
    let retry_reason = match active {
        Err(error) if is_retired(&error) => return Err(error),
        result => result.err().map(|error| error.kind()),
    };
    if let Some(line) = notes.note(started, || {
        format!("Infraternal agent HTTPS server link closed (error {retry_reason:?}). If this keeps happening, ask the server administrator to check this host's enrollment and the HTTPS link log. Reconnecting.")
    }) {
        infraternal_plugin_api::log_line!("{line}");
    }
    Ok(HttpsOutcome::Ended)
}

#[cfg(test)]
#[path = "remote_server_path_tests.rs"]
mod tests;
