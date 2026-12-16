//! The node's relay manager: the relay role it may serve and the relay paths its pairs use (D402).
//!
//! It is a child of `node_actions` so it can reach the node through the same owner lock,
//! briefly and never across an `.await`. Two independent parts:
//!
//! - **The relay role** ([`RelayManager::set_list`] with a `serve` part, D402 Q3/Q4): a QUIC
//!   relay on the given UDP port with the relay leaf the coordinator handed over. A node the
//!   unprivileged server started runs it on the socket the server handed it
//!   ([`set_relay_socket`], D436, #892) and never binds the port itself. Admission
//!   is "a host leaf from the deployment CA, not revoked"; every new list re-checks live
//!   connections, and each connection also ends when its leaf expires (`relay::Relay`). A
//!   renewed leaf is swapped in for new handshakes without a restart. The key stays in
//!   memory only: the role lives as long as the coordinator keeps sending it.
//! - **The relay paths** (D402 Q2, D285): one [`RelayPaths`] starts when a pair first needs a
//!   relay (see [`begin_paths`]). Lists reconcile the same slots and shims. Withdrawal,
//!   mesh shutdown and identity changes retire the pool before startup may open another.
//!   A node whose pairs all go direct holds no relay connection.
//!   After a complete configuration,
//!   every peer this node may exchange packets with gets one deadline [`GRACE`] after its
//!   configuration was installed. A pair with no `WireGuard` handshake since then is relayed
//!   ([`relay_path::direct_failed`]) and records why. This is the slice-1 backstop: the
//!   hard-NAT prediction (D402 Q6) and fast failover (Q7) build on it.
//!
//! **The server's own node** (#837): the mesh node embedded in the server process has no
//! host leaf, so it cannot pass the relay's TLS entrance, and the coordinator lists it no
//! relay. When it serves the relay role and is listed none, it uses that role as its own
//! relay over an in-memory pipe ([`OwnRelay`], `StreamAcceptor::serve_own_node`). That is the
//! lowest-latency way in (no socket, no TLS, no loopback hop) and the least code: the same
//! [`RelayPaths`] drivers, judge and shims run unchanged; only the carrier differs. A peer
//! with no UDP route to the server can then still finish a `WireGuard` handshake with it.
//!
//! Limits (docs/design/untrusted-server.md §5.3, D491): the embedded node uses the relay
//! only as a client for its coordinator and mesh roles. It must never end terminal or
//! screen traffic; that belongs to a separate infraternal agent service on the server's
//! host (D436). Nothing here adds such an endpoint, and none may be added on this path.
//!
//! Idle cost (D81): outbound traffic starts an in-flight check or retries pending recovery.
//! Without a check in flight there is no monitor timer. Relay connections start only when a
//! pair requests one and use their existing keep-alive (see `tls::KEEP_ALIVE`).

#[cfg(test)]
use super::Owner;
use super::SharedOwner;
/// Event-driven Linux direct-path health checks.
#[cfg(target_os = "linux")]
#[path = "direct_monitor.rs"]
mod direct_monitor;
/// Local stream entrance owned by the relay role.
#[path = "relay_stream_bridge.rs"]
mod stream_bridge;
use crate::{
    dataplane::{Config, Peer},
    policy::model::NodeId,
    relay_list::{RelayEntry, RelayList},
    relay_path::{
        self, DirectMove, DirectRace, EndpointUpdater, Event, PublishedPath, RelayPaths,
        RouteMtuUpdater, TcpFallback, resolve_relays as resolve,
    },
};
#[cfg(test)]
use infraternal_mesh_node::relay_peers::Pair;
use infraternal_mesh_node::{
    candidate_walks::active_peer_key as active_key,
    direct_probe::Answer,
    peer_stats::CounterMap,
    relay_peers::{GRACE, Reason, Schedule, label},
};
use infraternal_plugin_api::network_change::NetworkChanges;
use infraternal_plugin_relay::{
    relay::{Admission, Limits, Relay, StreamAcceptor},
    stream::{Carrier, OpenCarrier},
    tls::Credentials,
    wire::HostId,
};
use std::{
    collections::{BTreeMap, HashSet},
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::{Duration, SystemTime},
};
use tokio::time::Instant;

/// The enrolled host leaf a node presents to relays, as DER.
pub struct HostLeaf {
    /// The host leaf certificate.
    pub certificate: Vec<u8>,
    /// Its PKCS#8 private key; wiped when dropped.
    pub key: zeroize::Zeroizing<Vec<u8>>,
    /// The deployment CA certificates relay leaves must chain to.
    pub roots: Vec<Vec<u8>>,
    /// Opens the enrolled public HTTPS origin with its existing trust settings.
    pub websocket: Option<OpenCarrier>,
}

impl HostLeaf {
    /// The relay client's credentials for this leaf.
    fn credentials(self) -> Credentials {
        Credentials::from_der(self.certificate, self.key.to_vec(), self.roots)
    }
}

/// Where the node gets the host leaf it presents to relays: read fresh each time the paths
/// start, so a renewed host leaf is used from the next start on.
pub type CredentialSource = Arc<dyn Fn() -> io::Result<HostLeaf> + Send + Sync>;

/// The host leaf source the enrolled agent set, if any.
static CREDENTIALS: OnceLock<CredentialSource> = OnceLock::new();

/// Give this process's mesh node its host leaf for relay connections (the enrolled
/// infraternal agent does this at start). A node without it serves the relay role at most.
pub fn set_credentials(source: CredentialSource) {
    let _ = CREDENTIALS.set(source);
}

/// The relay's UDP socket the server handed this process (`agent --relay-fd`, D436, #892
/// plan r8), kept as the master copy for the process's whole life. It is close-on-exec and
/// never given to a relay itself: each relay role runs on a fresh clone of it.
static HANDED_SOCKET: OnceLock<std::net::UdpSocket> = OnceLock::new();

/// Keep `socket`, the relay's UDP socket the server handed this node, for every relay role
/// this process runs (D436, #892 plan r8). `port` is the relay port the server is configured
/// with, passed beside the socket (`--relay-port`).
///
/// The unprivileged server's embedded infraternal agent cannot bind the relay's low port;
/// the service manager binds it and the server passes a copy. Call this once at start. Each
/// relay role then wraps a fresh `try_clone()`, so the socket outlives every role change and
/// infraternal agent restart, and with no role the kernel simply drops what arrives. The
/// socket must already be close-on-exec, as any duplicate the shim makes is.
///
/// The socket must be bound exactly where the server's socket unit binds it, every IPv4
/// address on `port` ([`check_relay_address`]). A kept socket satisfies the Relay role's port
/// check ([`holds_relay_socket`]), so an unbound, loopback or other-port socket from a process
/// started some other way must not (#801 L1 d). The roster's signed Relay role is
/// still required on top.
/// # Errors
/// `InvalidInput` for a socket that is not UDP or not bound to the relay's address,
/// `AlreadyExists` when a socket was kept already.
pub fn set_relay_socket(socket: std::os::fd::OwnedFd, port: u16) -> io::Result<()> {
    if socket2::SockRef::from(&socket).r#type()? != socket2::Type::DGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the relay socket from the server is not a UDP socket",
        ));
    }
    let socket = std::net::UdpSocket::from(socket);
    check_relay_address(socket.local_addr()?, port)?;
    HANDED_SOCKET
        .set(socket)
        .map_err(|_| io::ErrorKind::AlreadyExists.into())
}

/// Whether `actual`, a handed relay socket's bound address, is the relay's: every IPv4 address
/// on the configured `port`, the address the server's `relay-udp` socket unit binds and the
/// server itself checks before it hands the socket on (`inherited_listeners::relay`).
///
/// An unbound socket reads as port 0, so it is refused like any other port; so is a socket
/// bound to one address only (loopback included), which remote hosts could not all reach.
/// # Errors
/// `InvalidInput` naming the mismatch.
fn check_relay_address(actual: SocketAddr, port: u16) -> io::Result<()> {
    let expected = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
    if port == 0 || actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the relay socket from the server is not bound to the relay's port on every address",
        ));
    }
    Ok(())
}

/// Whether this process holds a relay socket the server handed it ([`set_relay_socket`]).
/// The host's Relay role check reads it: a socket the service manager already bound on the
/// relay's port is as good as being allowed to bind that port (#801 L1 slice d).
#[must_use]
pub fn holds_relay_socket() -> bool {
    HANDED_SOCKET.get().is_some()
}

/// The variable the server's unit sets when it is socket-activated, inherited by the embedded
/// infraternal agent. It must stay equal to `infraternal_shim::listen_fds::ACTIVATED_ENV`.
const SOCKET_ACTIVATED_ENV: &str = "INFRATERNAL_SOCKET_ACTIVATED";

/// How the relay role gets its UDP socket (D436, #892 plan r8, r10).
#[derive(Clone, Copy, Debug)]
struct SocketSource {
    /// A socket handed in for this manager only; `None` uses the process's
    /// ([`set_relay_socket`]). Tests set it; production leaves it `None`.
    handed: Option<&'static std::net::UdpSocket>,
    /// Whether the process runs as root.
    root: bool,
    /// Whether the server is socket-activated ([`SOCKET_ACTIVATED_ENV`] is `1`).
    activated: bool,
}

impl SocketSource {
    /// This process's source, read once when the manager is made.
    fn process() -> Self {
        Self {
            handed: None,
            root: nix::unistd::Uid::effective().is_root(),
            activated: std::env::var_os(SOCKET_ACTIVATED_ENV).is_some_and(|value| value == "1"),
        }
    }

    /// Start a relay for `port`: on a clone of the handed socket when there is one, else on a
    /// socket of its own, unless this node must not bind the port itself. A refusal says why,
    /// with the OS error when there was one.
    fn start(
        self,
        port: u16,
        credentials: Credentials,
        admission: Admission,
    ) -> Result<Relay, (crate::relay_list::BindRefused, Option<io::Error>)> {
        use crate::relay_list::{BindRefused, needs_socket_unit};
        let refused = |error: io::Error| (BindRefused::from_kind(error.kind()), Some(error));
        if let Some(handed) = self.handed.or_else(|| HANDED_SOCKET.get()) {
            let bound = handed.local_addr().map_err(refused)?.port();
            if port != 0 && bound != port {
                // The socket unit names another port than the server's options: never bind
                // the asked-for port instead.
                return Err((BindRefused::SocketUnitMismatch, None));
            }
            let clone = handed.try_clone().map_err(refused)?;
            return Relay::start_on(clone, credentials, Limits::default(), admission)
                .map_err(refused);
        }
        if needs_socket_unit(port, self.root, self.activated) {
            return Err((BindRefused::NeedsSocketUnit, None));
        }
        let listen = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
        Relay::start(listen, credentials, Limits::default(), admission).map_err(refused)
    }
}

/// Namespace proofs run unenrolled `agent --fd 3` nodes, which have no host leaf. A build
/// with `test-support` (never shipped) reads one from the PEM files the proof names in
/// `INFRATERNAL_TEST_RELAY_HOST_LEAF` (certificate then key) and `INFRATERNAL_TEST_RELAY_CA`.
#[cfg(feature = "test-support")]
#[must_use]
pub fn test_credentials(websocket: Option<OpenCarrier>) -> Option<CredentialSource> {
    let leaf = std::env::var_os("INFRATERNAL_TEST_RELAY_HOST_LEAF")?;
    let ca = std::env::var_os("INFRATERNAL_TEST_RELAY_CA")?;
    Some(Arc::new(move || {
        let leaf = std::fs::read(&leaf)?;
        let ca = std::fs::read(&ca)?;
        let refused = || io::Error::from(io::ErrorKind::InvalidData);
        let certificate = openssl::x509::X509::from_pem(&leaf).map_err(|_| refused())?;
        let key = openssl::pkey::PKey::private_key_from_pem(&leaf).map_err(|_| refused())?;
        let root = openssl::x509::X509::from_pem(&ca).map_err(|_| refused())?;
        Ok(HostLeaf {
            certificate: certificate.to_der().map_err(|_| refused())?,
            key: zeroize::Zeroizing::new(key.private_key_to_pkcs8().map_err(|_| refused())?),
            roots: vec![root.to_der().map_err(|_| refused())?],
            websocket: websocket.clone(),
        })
    }))
}

/// Shipping builds have no test host leaf.
#[cfg(not(feature = "test-support"))]
fn test_credentials(_websocket: Option<OpenCarrier>) -> Option<CredentialSource> {
    None
}

/// The running relay role.
struct Role {
    relay: Relay,
    /// The relay's UUID from its leaf's relay URI. It names the server's own node in the
    /// relay table (see [`OwnRelay`]); no enrolled host can hold it.
    id: Option<HostId>,
    /// Lifetime of the local WebSocket bridge, when configured by the server.
    bridge: Option<stream_bridge::Listener>,
    revoked: Arc<RwLock<HashSet<HostId>>>,
    name: String,
    port: u16,
    leaf: String,
    roots: Vec<String>,
}

impl Role {
    /// This role as the relay of the node that runs it, when the role has a relay id.
    fn own_relay(&self) -> Option<OwnRelay> {
        Some(OwnRelay {
            entry: RelayEntry {
                name: self.name.clone(),
                port: self.port,
                addresses: Vec::new(),
                websocket: true,
            },
            acceptor: self.relay.stream_acceptor(),
            host: self.id?,
        })
    }
}

/// The relay role of this process, used by its own node when the coordinator lists it no
/// relay (the server's embedded node, #837). See the module doc for the §5.3 limits.
#[derive(Clone)]
struct OwnRelay {
    /// The one list entry the node runs on. Never saved: it exists only while the role does.
    entry: RelayEntry,
    /// The role's forwarding table, entered without TLS.
    acceptor: StreamAcceptor,
    /// The registration name in the relay table: the relay's own id.
    host: HostId,
}

/// Bytes buffered in each direction of the in-memory pipe: room for many full datagrams, so
/// a burst never waits on the other task while it is still runnable.
const OWN_RELAY_PIPE: usize = 64 * 1024;

impl OwnRelay {
    /// A carrier source whose every dial is a fresh in-memory pipe into the relay role.
    fn open(&self) -> OpenCarrier {
        let acceptor = self.acceptor.clone();
        let host = self.host;
        Arc::new(move || {
            let acceptor = acceptor.clone();
            Box::pin(async move {
                let (node, relay) = tokio::io::duplex(OWN_RELAY_PIPE);
                tokio::spawn(async move { acceptor.serve_own_node(relay, host).await });
                Ok(Box::new(node) as Box<dyn Carrier>)
            })
        })
    }
}

/// What a start of the relay paths authenticates with.
#[derive(Clone)]
enum PathsIdentity {
    /// The enrolled host leaf: QUIC and the HTTPS fallback, with inner TLS.
    Leaf(CredentialSource),
    /// The process's own relay role, over an in-memory pipe.
    OwnRelay(OwnRelay),
}

/// The running relay paths and what they were started for.
struct Paths {
    running: Arc<RelayPaths>,
    /// Discards status notices queued by a replaced paths instance.
    generation: u64,
    /// Started on this process's own relay role rather than a host leaf. A pool of one kind
    /// is never reconciled into the other: the own relay has a single in-memory slot and no
    /// inner TLS, so a switch either way closes the pool and starts a fresh one.
    own: bool,
}

/// Pair-local setup and registration state. A retry backoff is a timestamp, never a timer.
struct Recovery {
    generation: u64,
    reason: Reason,
    /// Whether an outbound link check needs to notify the passive peer.
    notify: bool,
    next_attempt: Instant,
    delay: Duration,
    endpoint: Option<SocketAddr>,
    path: PublishedPath,
    /// A restart, wake or network event that is racing a fresh direct handshake.
    race_started: Option<SystemTime>,
    /// An expired race may resume on traffic without waiting for a prior direct handshake.
    parked_race: bool,
}

/// Keep a coordinator replay separate from the durable fallback during startup.
struct StartupReplacement {
    relays: Vec<RelayEntry>,
    /// The saved pool gets a head start only while a pair needs a carrier.
    offer_at: Option<Instant>,
}

/// Leave room for a replacement dial inside the two-second recovery race.
const SAVED_RELAY_HEAD_START: Duration = Duration::from_millis(500);

impl Recovery {
    /// Record the intent to use a relay without changing the selected carrier.
    fn new(generation: u64, reason: Reason, notify: bool) -> Self {
        Self {
            generation,
            reason,
            notify,
            next_attempt: Instant::now(),
            delay: Duration::from_millis(250),
            endpoint: None,
            path: PublishedPath::Pending,
            race_started: None,
            parked_race: false,
        }
    }

    /// Admit at most one attempt in each backoff window, capped at four seconds.
    fn attempt(&mut self, now: Instant) -> bool {
        if self.path != PublishedPath::Pending || now < self.next_attempt {
            return false;
        }
        self.next_attempt = now + self.delay;
        self.delay = (self.delay * 2).min(Duration::from_secs(4));
        self.parked_race = false;
        true
    }

    /// Drop the race registration while remembering a request that app traffic can retry.
    fn park_race(&mut self) -> Option<SocketAddr> {
        self.race_started = None;
        self.parked_race = self.path == PublishedPath::Pending;
        self.endpoint.take()
    }
}

/// A prepared host DNS refresh. Linux work can block on the host resolver.
pub(super) enum DnsRefresh {
    /// An inactive node or a synchronous result.
    Ready(io::Result<bool>),
    /// Host resolver work that can run without the node owner lock.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    Blocking(Box<dyn FnOnce() -> io::Result<bool> + Send>),
}

impl From<io::Result<bool>> for DnsRefresh {
    /// Use a synchronous outcome when there is no blocking resolver work.
    fn from(result: io::Result<bool>) -> Self {
        Self::Ready(result)
    }
}

/// The newest DNS job still waiting to run.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
struct DnsJob {
    /// The relay intent this job may complete.
    generation: u64,
    /// The prepared node DNS snapshot and its refresh operation.
    refresh: Box<dyn FnOnce() -> io::Result<bool> + Send>,
}

/// The one DNS worker and the newest job waiting behind it. A job only waits while the
/// worker runs; newer intent replaces it.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
#[derive(Default)]
enum DnsQueue {
    /// No worker runs and no job waits.
    #[default]
    Idle,
    /// A worker runs. It takes the waiting job, if any, when it finishes the current one.
    Running(Option<DnsJob>),
}

#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
impl DnsQueue {
    /// Drop a waiting job that newer intent or a mesh-down made obsolete.
    fn drop_waiting(&mut self) {
        if let Self::Running(waiting) = self {
            *waiting = None;
        }
    }
}

/// Whether the accepted relay intent is waiting on host DNS.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum DnsStatus {
    /// The active list owes no host update.
    #[default]
    Clean,
    /// A failed or interrupted refresh can retry on a later event.
    Deferred,
    /// The current intent already has a refresh in progress.
    Refreshing,
}

/// Everything behind the manager's one lock (never held across an `.await`).
#[derive(Default)]
struct State {
    /// The relay transports workers can start with the current host DNS state.
    relays: Vec<RelayEntry>,
    /// The complete list to retry when host DNS was unavailable.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pending_relays: Option<Vec<RelayEntry>>,
    /// A numeric fallback may still owe the host a refresh to retire older DNS rules.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    dns_status: DnsStatus,
    /// Incremented before admitting new intent or retiring the node.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    dns_generation: u64,
    /// Keep one worker and only the newest job waiting behind it.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    dns_queue: DnsQueue,
    role: Option<Role>,
    /// Set while the node runs on its own relay role because no relay is listed.
    own_relay: Option<OwnRelay>,
    /// The own relay entry the node just left, which was published without host DNS. The
    /// next install must refresh even an unchanged list (that entry, now listed), so its
    /// names get host DNS. Linux owes this as `pending_relays` instead.
    #[cfg(not(all(target_os = "linux", feature = "mesh-dns")))]
    left_own: Option<RelayEntry>,
    /// The agent's signed relay authorization, when this manager serves an enrolled node.
    role_check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    paths: Option<Paths>,
    /// A mesh-down pool that must finish closing before any new drivers can start.
    retiring_paths: Option<Arc<RelayPaths>>,
    /// Serializes carrier shutdown and creation across all generations of this node.
    pool_lifecycle: Arc<tokio::sync::Mutex<()>>,
    /// Relay requests and their shim registrations, keyed by installed peer.
    recovery: BTreeMap<NodeId, Recovery>,
    schedule: Schedule,
    /// The restored or newly applied mesh has populated its relay schedule.
    schedule_initialized: bool,
    /// One Link request per pair and configuration generation.
    attaching: BTreeMap<NodeId, u64>,
    #[cfg(target_os = "linux")]
    wake_sender: Option<tokio::sync::broadcast::Sender<infraternal_protocol::RelayWake>>,
    /// The list changed and needs reconciliation on the current pool.
    starting: bool,
    /// A committed mesh key requires new pair tokens and shims.
    reidentify: bool,
    /// Where a replacement can commit the last working list.
    relay_directory: Option<std::path::PathBuf>,
    /// The relay list already committed to disk.
    saved_relays: Vec<RelayEntry>,
    /// A replay received before the saved carriers have established a pair.
    startup_replacement: Option<StartupReplacement>,
    /// The desired list that finished resolution and reached the carrier pool.
    resolved_relays: Vec<RelayEntry>,
    /// Stale starts are rejected before they can create carrier drivers.
    paths_generation: u64,
    /// The generation of a start or replacement in progress.
    paths_starting: Option<u64>,
    /// Shared host network-change bus passed to each started [`RelayPaths`] (#580).
    network_changes: Option<NetworkChanges>,
    /// The current engine gives out its probe receiver once. Reuse it when the relay
    /// list changes without an engine restart.
    direct_answers: Option<Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Answer>>>>,
    /// What the relay last saw as this node's mesh port's public address (#1085).
    #[cfg(target_os = "linux")]
    reflexive: RelayReflexive,
}

/// The public address and port a relay saw this node's mesh packets come from, and whether the
/// coordinator has yet to hear about a change (#1085).
///
/// D196 has each node "learn its public address from the server and relays"; the server half
/// is `presence.rs`, and this is the relay half. Each relay connection that comes up asks once
/// ([`observe_reflexive`]), with the authenticated probe from the mesh port itself (seam C,
/// D313 Q1), so the answer is the mapping peers must aim at. The node reports it in its
/// candidate reply, and the coordinator publishes it only while the server can vouch for its IP
/// (`candidates::vouched_relay_reflexive`).
///
/// A failed observation clears the address rather than keeping an old one: after a network
/// change the old mapping is gone, and an address nobody saw lately must not be published. A
/// relay that goes down keeps it, because the relay coming back up asks again, and clearing on
/// every short drop would republish the mesh twice for nothing.
///
/// Observations run concurrently (one per relay connection that comes up) and take up to two
/// seconds, so they can finish out of order. Each gets a number when it starts ([`Self::begin`]);
/// a result older than the one the state holds is dropped, and a failure clears the address only
/// when it comes from the relay that produced it. So a slow failure from a relay that flapped, or
/// from a backup relay that cannot probe, never wipes a fresher good answer.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RelayReflexive {
    /// The last address a relay answered, `None` before any answer or after a failed one.
    address: Option<SocketAddr>,
    /// The address changed since the coordinator was last told (`mesh.changed`).
    changed: bool,
    /// How many observations were started; the last one started has this number.
    started: u64,
    /// The number of the observation whose result the state holds, 0 before any.
    applied: u64,
    /// The relay whose answer `address` is, `None` while there is no address.
    producer: Option<usize>,
}

#[cfg(target_os = "linux")]
impl RelayReflexive {
    /// Number a new observation; pass the number to [`Self::observed`] with its result.
    fn begin(&mut self) -> u64 {
        self.started += 1;
        self.started
    }

    /// Take the result of observation `attempt` through relay `relay`; a change is remembered for
    /// [`Self::take_change`].
    ///
    /// A result older than the one held is dropped. A carrier that cannot probe (the HTTPS
    /// standby, a relay without IPv4: `Unsupported`) or a slot that closed meanwhile
    /// (`NotConnected`) says nothing about the mapping, so it leaves the answer alone. A probe
    /// that went out and failed clears the answer only when `relay` produced it: another relay
    /// failing says nothing about this one's path.
    fn observed(&mut self, attempt: u64, relay: usize, result: &io::Result<SocketAddr>) {
        if attempt <= self.applied {
            return;
        }
        let address = match result {
            Ok(address) => Some(*address),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Unsupported | io::ErrorKind::NotConnected
                ) =>
            {
                return;
            }
            Err(_) if self.producer != Some(relay) => return,
            Err(_) => None,
        };
        self.applied = attempt;
        self.producer = address.map(|_| relay);
        self.set(address);
    }

    /// Forget the address, as when the mesh stops; a change is remembered as with a failure.
    /// Observations already running are dropped by the paths generation, not here.
    fn clear(&mut self) {
        self.producer = None;
        self.set(None);
    }

    /// Hold `address`, marking a change when it differs from the one held.
    fn set(&mut self, address: Option<SocketAddr>) {
        if address != self.address {
            self.address = address;
            self.changed = true;
        }
    }

    /// Whether the address changed since the last call, resetting the mark.
    fn take_change(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    /// The address for a candidate reply, resetting the change mark: the reply already tells
    /// the coordinator, so a `mesh.changed` for the same address would only make it ask again.
    fn take_for_reply(&mut self) -> Option<SocketAddr> {
        self.changed = false;
        self.address
    }
}

/// Ask relay `relay` of `paths` once which public address it sees for this node's mesh port, and
/// record the answer in `state` unless the paths it came from were replaced meanwhile (#1085).
///
/// It sends at most three probes (`PROBE_WAITS`, under two seconds) and sets no timer of its own
/// (D81): a relay connection coming up is the only trigger, and a network change brings the
/// connection down and up again.
#[cfg(target_os = "linux")]
async fn observe_reflexive(
    paths: Arc<RelayPaths>,
    observer: Arc<relay_path::Observer>,
    state: Arc<Mutex<State>>,
    relay: usize,
    generation: u64,
    attempt: u64,
) {
    let result = paths.observe(observer.as_ref(), relay).await;
    if let Err(error) = &result {
        tracing::debug!(%error, relay, "relay: no public address observation");
    }
    let mut state = lock(&state);
    if state
        .paths
        .as_ref()
        .is_some_and(|current| current.generation == generation)
    {
        state.reflexive.observed(attempt, relay, &result);
    }
}

impl State {
    /// A pending pair can use a carrier during its current recovery attempt.
    fn needs_carrier(&self) -> bool {
        self.recovery
            .values()
            .any(|pair| pair.path == PublishedPath::Pending && !pair.parked_race)
    }

    /// Whether `relays` is exactly this node's own relay role (#837): an in-memory pipe, with
    /// no name for host DNS to resolve and no saved carrier it must be proved against.
    fn is_own(&self, relays: &[RelayEntry]) -> bool {
        self.own_relay
            .as_ref()
            .is_some_and(|own| relays == std::slice::from_ref(&own.entry))
    }

    /// Whether a start for `own` (or for a new mesh identity) must close the running pool
    /// instead of reconciling its relays in place. An own relay that changed, or a switch to
    /// or from it, gets fresh drivers: its single slot cannot be reconciled onto another
    /// relay, and a leaf pool cannot take the leafless carrier, nor the reverse.
    fn rebuilds_pool(&self, reidentify: bool, own: bool) -> bool {
        reidentify || own || self.paths.as_ref().is_some_and(|paths| paths.own)
    }

    /// The list the manager is working toward: a staged startup replacement, or the list
    /// published now.
    fn intended(&self) -> &[RelayEntry] {
        self.startup_replacement
            .as_ref()
            .map_or(&self.relays, |staged| &staged.relays)
    }

    /// The saved entries whose names must stay resolvable while `relays` is installed: all
    /// of them unless the new list is a withdrawal.
    #[cfg(feature = "mesh-dns")]
    fn saved_names_for(&self, relays: &[RelayEntry]) -> &[RelayEntry] {
        if relays.is_empty() {
            &[]
        } else {
            &self.saved_relays
        }
    }

    /// Whether a complete `relays` must wait behind the saved list (the owner's elimination
    /// rule): it differs from the saved list, and no pair runs on the saved carriers yet, or a
    /// replacement is already staged.
    fn stages_behind_saved(&self, relays: &[RelayEntry]) -> bool {
        let running_saved = self.paths.as_ref().is_some_and(|paths| {
            self.schedule
                .pairs
                .keys()
                .any(|node| paths.running.active_carrier(label(*node)).is_some())
        });
        !relays.is_empty()
            && !self.is_own(relays)
            && !self.saved_relays.is_empty()
            && self.relays != relays
            && (!running_saved || self.startup_replacement.is_some())
            && self.saved_relays != relays
    }

    /// Offer the replacement to the existing pool. Only peer proof can save it.
    fn offer_startup_replacement(&mut self) -> bool {
        let Some(replacement) = self.startup_replacement.take() else {
            return false;
        };
        self.relays = replacement.relays;
        self.request_replacement();
        true
    }

    /// Arm one deadline across repeated copies of the same coordinator replay.
    fn arm_startup_replacement(&mut self) -> Option<Instant> {
        if !self.needs_carrier() {
            return None;
        }
        let replacement = self.startup_replacement.as_mut()?;
        if replacement.offer_at.is_some() {
            return None;
        }
        let offer_at = Instant::now() + SAVED_RELAY_HEAD_START;
        replacement.offer_at = Some(offer_at);
        Some(offer_at)
    }

    /// Invalidates a worker that has reserved a start, even before it installs paths.
    fn retire_start(&mut self) -> bool {
        if self.paths_starting.take().is_none() {
            return false;
        }
        self.paths_generation = self.paths_generation.wrapping_add(1);
        true
    }

    /// A list or identity change keeps the demand from any retired start.
    fn request_replacement(&mut self) {
        let was_starting = self.retire_start();
        self.starting |= was_starting || self.paths.is_some();
    }

    /// Whether a worker still has the current list and the right to publish.
    fn matches_start(&self, generation: u64, relays: &[RelayEntry]) -> bool {
        self.paths_generation == generation && self.relays == relays
    }

    /// Reserves paths for a queued replacement or the first pair that needs one.
    fn begin_paths(&mut self, identity: PathsIdentity) -> Option<PathsStart> {
        let wanted = self.needs_carrier();
        let replace =
            std::mem::take(&mut self.starting) && (self.paths.is_some() || !self.relays.is_empty());
        let first = self.paths.is_none()
            && self.paths_starting.is_none()
            && wanted
            && !self.relays.is_empty();
        if !replace && !first {
            return None;
        }
        self.paths_generation = self.paths_generation.wrapping_add(1);
        let generation = self.paths_generation;
        self.paths_starting = Some(generation);
        Some(PathsStart {
            relays: self.relays.clone(),
            generation,
            identity,
            reidentify: self.reidentify,
        })
    }
}

/// Clears [`State::paths_starting`] when a start ends, whichever way it ends.
struct Starting {
    state: Arc<Mutex<State>>,
    generation: u64,
}

impl Drop for Starting {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        if state.paths_starting == Some(self.generation) {
            state.paths_starting = None;
        }
    }
}

/// The node's relay role and relay paths.
pub(super) struct RelayManager {
    owner: Arc<SharedOwner>,
    state: Arc<Mutex<State>>,
    /// The relay's own runtime, made on first use: plugin actions run outside any runtime,
    /// and relayed packets should not share the agent's event loop. Its two worker threads
    /// park when nothing is relayed, so an idle node pays no wakeups (D81); a node with no
    /// relays and no role never creates it.
    runtime: OnceLock<tokio::runtime::Runtime>,
    /// Serializes `redirect` updates so rapid snapshots never install an older candidate list
    /// over a newer one (#580, P2-5).
    redirect_lock: Arc<tokio::sync::Mutex<()>>,
    /// Where the relay role gets its UDP socket (D436, #892).
    socket: Mutex<SocketSource>,
    /// Waits for power and network events without a timer.
    network_watcher: Mutex<Option<tokio::task::AbortHandle>>,
    #[cfg(target_os = "linux")]
    monitor: Mutex<Option<direct_monitor::Monitor>>,
    /// Test only: keeps this manager the one writer of the process-wide protected DNS list
    /// until it drops (#705).
    #[cfg(all(
        test,
        feature = "mesh-dns",
        feature = "relay",
        any(target_os = "linux", target_os = "macos")
    ))]
    _protected_list_test_guard: crate::node_actions::RelayDnsTestGuard,
}

impl Drop for RelayManager {
    fn drop(&mut self) {
        // Dropping a runtime from inside another one panics; let it wind down on its own.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Recover a mutex lock, taking the data of a poisoned one (no invariant spans a panic here).
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The Mac node's way to move a peer to a direct address.
#[cfg(target_os = "macos")]
fn direct_move(node: &crate::node::Node, peer: &Peer) -> io::Result<Option<DirectMove>> {
    node.relay_direct_move(peer).map(Some)
}

/// The Linux node's way to move a peer to a direct address, if its engine has one.
#[cfg(target_os = "linux")]
fn direct_move(node: &crate::node::Node, peer: &Peer) -> io::Result<Option<DirectMove>> {
    node.relay_direct_move(peer)
}

/// Hands the relay paths the node's engine callbacks, taking the owner lock only for the
/// moment each callback is built.
struct OwnerUpdater(Arc<SharedOwner>, Option<SystemTime>);

impl OwnerUpdater {
    /// Build callbacks for an ordinary path change.
    fn new(owner: Arc<SharedOwner>) -> Self {
        Self(owner, None)
    }

    /// Run `run` on the restored node under the owner lock, briefly.
    fn with_node<T>(&self, run: impl FnOnce(&crate::node::Node) -> io::Result<T>) -> io::Result<T> {
        let mut owner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let node = owner
            .node()
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?;
        run(node)
    }
}

impl EndpointUpdater for OwnerUpdater {
    /// A current direct handshake can win the race before the shim moves the endpoint.
    fn direct_race(&self, peer: &Peer) -> Option<DirectRace> {
        let started = self.1?;
        let owner = self.0.clone();
        let key = active_key(peer);
        Some(Arc::new(move || {
            OwnerUpdater::new(owner.clone())
                .with_node(|node| {
                    let counters = node.counters()?;
                    let current = counters.get(&key);
                    Ok(current
                        .filter(|_| !relay_path::direct_failed(current, started))
                        .and_then(|counter| counter.endpoint)
                        .map(infraternal_mesh_node::direct_probe::canonical)
                        .filter(|endpoint| !endpoint.ip().is_loopback()))
                })
                .ok()
                .flatten()
        }))
    }

    fn starts_from_both_ends(&self) -> bool {
        // A restored node always may (`GotaTun` settles crossing starts); no node may not.
        self.with_node(|_| Ok(())).is_ok()
    }

    fn handshake_preparer(
        &self,
        peer: &Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.with_node(|node| node.relay_handshake_preparer(peer))
    }

    fn handshake_starter(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.with_node(|node| node.relay_handshake_starter(peer))
    }

    fn direct_move(&self, peer: &Peer) -> io::Result<Option<DirectMove>> {
        self.with_node(|node| direct_move(node, peer))
    }

    fn rehandshake(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.with_node(|node| node.relay_rehandshake(peer))
    }

    fn route_mtu_updater(&self, peer: &Peer) -> RouteMtuUpdater {
        match self.with_node(|node| Ok(node.relay_route_mtu_updater(peer))) {
            Ok(updater) => updater,
            // A stopped node has no route to update; a later reinstall builds a new one.
            Err(_) => Arc::new(|_| Ok(())),
        }
    }

    fn restorer(&self, peer: &Peer) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        let owner = self.0.clone();
        let key = active_key(peer);
        Ok(Arc::new(move || {
            OwnerUpdater::new(owner.clone()).with_node(|node| node.restore_relay_endpoint(key))
        }))
    }
}

/// Result of applying a pushed [`RelayList`] to [`RelayManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SetListOutcome {
    /// Whether the relay role accepted the update.
    pub accepted: bool,
    /// The UDP port the relay role serves on, when active.
    pub serving: Option<u16>,
    /// Whether the local WebSocket stream entrance is listening.
    pub websocket: bool,
    /// Why the relay role could not bind its port, when it could not.
    pub bind_refused: Option<crate::relay_list::BindRefused>,
}

impl SetListOutcome {
    /// Default reply when no relay manager is attached to the plugin.
    pub(super) const fn unchanged() -> Self {
        Self {
            accepted: true,
            serving: None,
            websocket: false,
            bind_refused: None,
        }
    }
}

impl RelayManager {
    /// Require the host's current signed role before accepting new serve requests.
    pub(super) fn require_role(&self, allowed: Arc<dyn Fn() -> bool + Send + Sync>) {
        lock(&self.state).role_check = Some(allowed);
    }

    /// Drop the serving transports while leaving the host's outbound relay paths intact.
    pub(super) fn revoke_role(&self) {
        let role = lock(&self.state).role.take();
        drop(role);
    }

    /// A manager for `owner`'s node that starts from the relay list saved last (D285).
    pub(super) fn new(owner: Arc<SharedOwner>, saved: &RelayList) -> Arc<Self> {
        // Tests: take the protected-list guard before the first write below. Taken after it,
        // a test building a plugin replaced the list another test was asserting on, then
        // waited for the guard. That was too late (#580, #705).
        #[cfg(all(
            test,
            feature = "mesh-dns",
            feature = "relay",
            any(target_os = "linux", target_os = "macos")
        ))]
        let protected_list_test_guard = crate::node_actions::relay_dns_test_guard();
        #[cfg(feature = "mesh-dns")]
        crate::dns_integration::set_protected_relay_hosts(
            saved.relays.iter().map(|relay| relay.name.as_str()),
        );
        let state = State {
            #[cfg(not(all(target_os = "linux", feature = "mesh-dns")))]
            relays: saved.relays.clone(),
            #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
            pending_relays: (!saved.relays.is_empty()).then(|| saved.relays.clone()),
            saved_relays: saved.relays.clone(),
            ..State::default()
        };
        Arc::new(Self {
            owner,
            state: Arc::new(Mutex::new(state)),
            runtime: OnceLock::new(),
            redirect_lock: Arc::new(tokio::sync::Mutex::new(())),
            socket: Mutex::new(SocketSource::process()),
            network_watcher: Mutex::new(None),
            #[cfg(target_os = "linux")]
            monitor: Mutex::default(),
            #[cfg(all(
                test,
                feature = "mesh-dns",
                feature = "relay",
                any(target_os = "linux", target_os = "macos")
            ))]
            _protected_list_test_guard: protected_list_test_guard,
        })
    }

    /// Keep private notices on the control transport. With no receiver, the active side can
    /// still ask its relay, and two active peers can form the link on their own.
    #[cfg(target_os = "linux")]
    pub(super) fn set_wake_sender(
        &self,
        sender: Option<tokio::sync::broadcast::Sender<infraternal_protocol::RelayWake>>,
    ) {
        lock(&self.state).wake_sender = sender;
    }

    /// A relay list can arrive after the first complete configuration.
    #[cfg(target_os = "linux")]
    pub(super) fn refresh_direct(&self) {
        if let Ok(config) =
            OwnerUpdater::new(self.owner.clone()).with_node(|node| Ok(node.config().cloned()))
        {
            self.watch_direct(config.as_ref());
        }
    }

    /// Subscribe only while a configured Linux mesh has an available relay list.
    #[cfg(target_os = "linux")]
    fn watch_direct(&self, config: Option<&Config>) {
        let mut monitor = lock(&self.monitor);
        let Some(config) = config.filter(|config| {
            config.local_key.is_some()
                && self.has_relays()
                && config
                    .peers
                    .values()
                    .any(crate::dataplane::PeerPolicy::has_network_access)
        }) else {
            monitor.take();
            return;
        };
        let Ok(Some(port)) =
            OwnerUpdater::new(self.owner.clone()).with_node(|node| Ok(node.listen_port()))
        else {
            monitor.take();
            return;
        };
        let current = monitor.as_mut().filter(|watch| watch.can_update(port));
        let result = if let Some(current) = current {
            current.update(config)
        } else {
            monitor.take();
            let Some(handle) = self.handle() else {
                return;
            };
            direct_monitor::Monitor::start(
                &handle,
                self.owner.clone(),
                self.state.clone(),
                port,
                config,
            )
            .map(|watch| *monitor = Some(watch))
        };
        if let Err(error) = result {
            // The data plane and its ordinary install deadline remain available.
            tracing::warn!(kind = ?error.kind(), "relay: could not watch Linux direct traffic");
        }
    }

    /// Only a peer in the applied snapshot can join a wake. Match its existing rendezvous
    /// token locally before touching the engine, and never emit a wake in response.
    pub(super) fn receive_wake(&self, wake: infraternal_protocol::RelayWake) {
        let relays = lock(&self.state).relays.clone();
        let peer = OwnerUpdater::new(self.owner.clone()).with_node(|node| {
            let config = node.config().ok_or(io::ErrorKind::NotConnected)?;
            let (peer, policy) = infraternal_mesh_node::relay_wake::allowed_peer(config, wake.pair)
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let secret = node_pair_secret(node)?;
            if relays.iter().any(|relay| {
                secret
                    .token(&policy.peer.active_key(), &relay.name)
                    .is_some_and(|token| token.0 == wake.session)
            }) {
                Ok(peer)
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        });
        let Ok(peer) = peer else {
            return;
        };
        let generation = lock(&self.state)
            .schedule
            .pairs
            .get(&peer)
            .map(|pair| pair.generation);
        if let Some(generation) = generation {
            let owner = self.owner.clone();
            let state = self.state.clone();
            self.spawn(async move {
                judge(
                    &owner,
                    &state,
                    peer,
                    generation,
                    Some(Reason::NoDirectAnswer),
                )
                .await;
            });
        }
    }

    /// The relay runtime's handle, creating the runtime on first use.
    fn handle(&self) -> Option<tokio::runtime::Handle> {
        if let Some(runtime) = self.runtime.get() {
            return Some(runtime.handle().clone());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("infraternal-relay")
            .enable_all()
            .build()
            .inspect_err(|error| tracing::warn!(%error, "relay: no runtime"))
            .ok()?;
        let handle = runtime.handle().clone();
        if let Err(runtime) = self.runtime.set(runtime) {
            runtime.shutdown_background();
        }
        Some(handle)
    }

    /// Run `future` on the relay runtime.
    fn spawn(&self, future: impl std::future::Future<Output = ()> + Send + 'static) {
        if let Some(handle) = self.handle() {
            handle.spawn(future);
        }
    }

    /// Applies a pushed list. The caller holds `Owner` while preparing any DNS work.
    pub(super) fn set_list<R: Into<DnsRefresh>>(
        self: &Arc<Self>,
        list: &RelayList,
        directory: Option<&std::path::Path>,
        refresh_dns: impl FnOnce() -> R,
    ) -> SetListOutcome {
        lock(&self.state).relay_directory = directory.map(std::path::Path::to_owned);
        let role = self.set_role(list, directory);
        let (relays, switched) = self.listed_or_own(list);
        let ready = self.install_relays(&relays, refresh_dns);
        if let Err(error) = ready {
            tracing::warn!(%error, "relay: host DNS could not be updated");
            return SetListOutcome {
                accepted: false,
                ..role
            };
        }
        if switched {
            // The list may be unchanged (the own relay's entry, now listed), so installing it
            // started nothing; the pool still has to change identity.
            self.start_paths();
        }
        role
    }

    /// The relays this node runs on: the listed ones, or its own relay role when none is
    /// listed and it serves one (#837). Records which, so the paths start the right way, and
    /// returns whether the node switched to or from its own relay. A switch retires the
    /// running pool or any start in flight: neither kind of pool can carry the other.
    fn listed_or_own(&self, list: &RelayList) -> (Vec<RelayEntry>, bool) {
        let mut state = lock(&self.state);
        let own = if list.relays.is_empty() {
            state.role.as_ref().and_then(Role::own_relay)
        } else {
            None
        };
        let switched =
            state.own_relay.as_ref().map(|own| &own.entry) != own.as_ref().map(|own| &own.entry);
        // The own relay was published without host DNS. A list that needs it must not
        // inherit that: owing it as pending makes the install refresh, even when the listed
        // entry equals the own one and the list itself does not change.
        #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
        if state.own_relay.is_some()
            && own.is_none()
            && state.pending_relays.is_none()
            && requires_host_dns(&list.relays)
        {
            state.pending_relays = Some(list.relays.clone());
        }
        #[cfg(not(all(target_os = "linux", feature = "mesh-dns")))]
        if own.is_none()
            && let Some(left) = &state.own_relay
        {
            state.left_own = Some(left.entry.clone());
        }
        state.own_relay = own;
        if switched {
            state.request_replacement();
        }
        let relays = state
            .own_relay
            .as_ref()
            .map_or_else(|| list.relays.clone(), |own| vec![own.entry.clone()]);
        (relays, switched)
    }

    /// Retries saved or deferred intent on activation. Returns true when a path can start.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pub(super) fn activate_pending<R: Into<DnsRefresh>>(
        self: &Arc<Self>,
        refresh_dns: impl FnOnce() -> R,
    ) -> bool {
        let pending = lock(&self.state).pending_relays.clone();
        let Some(pending) = pending else {
            return false;
        };
        match self.install_relays(&pending, refresh_dns) {
            Ok(ready) => ready,
            Err(error) => {
                tracing::warn!(%error, "relay: saved relay names are waiting for host DNS");
                false
            }
        }
    }

    /// Requalify the named paths when a key change restarts the relay workers.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pub(super) fn recheck_named_paths(self: &Arc<Self>, refresh_dns: impl FnOnce() -> DnsRefresh) {
        {
            let mut state = lock(&self.state);
            if state.pending_relays.is_none()
                && !state.is_own(&state.relays)
                && requires_host_dns(&state.relays)
            {
                state.pending_relays = Some(state.relays.clone());
            }
        }
        self.activate_pending(refresh_dns);
    }

    /// Publish withdrawals and listed UDP first. Only the current DNS result can
    /// release the rest of the list for new connections.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn install_relays<R: Into<DnsRefresh>>(
        self: &Arc<Self>,
        relays: &[RelayEntry],
        refresh_dns: impl FnOnce() -> R,
    ) -> io::Result<bool> {
        let mut state = lock(&self.state);
        // The own relay never joins a refresh, not even one in flight for its same entry
        // while it was listed: it publishes below without host DNS (#837).
        if state.pending_relays.as_deref() == Some(relays)
            && state.dns_status == DnsStatus::Refreshing
            && !state.is_own(relays)
        {
            // A fresh activation is evidence that the old resolver snapshot may be stale.
            // Advance the epoch so that snapshot cannot finish this intent, then coalesce
            // one replacement job behind the worker. This retry has no timer or idle wake.
            state.dns_generation = state.dns_generation.wrapping_add(1);
            let generation = state.dns_generation;
            drop(state);
            return match refresh_dns().into() {
                DnsRefresh::Ready(result) => self.finish_dns(generation, result),
                DnsRefresh::Blocking(refresh) => {
                    self.queue_dns(DnsJob {
                        generation,
                        refresh,
                    });
                    Ok(true)
                }
            };
        }
        if state.intended() == relays && state.pending_relays.is_none() {
            return Ok(true);
        }
        // The own relay publishes at once: host DNS has nothing to resolve for it, and a
        // refresh would hold the node's only relay behind an unrelated resolver (#837).
        let refresh = !state.is_own(relays)
            && (relays.is_empty()
                || state.dns_status != DnsStatus::Clean
                || requires_host_dns(relays)
                || requires_host_dns(&state.relays)
                || state
                    .pending_relays
                    .as_deref()
                    .is_some_and(requires_host_dns));
        state.dns_generation = state.dns_generation.wrapping_add(1);
        let generation = state.dns_generation;
        state.dns_queue.drop_waiting();
        state.dns_status = if refresh {
            DnsStatus::Refreshing
        } else {
            DnsStatus::Clean
        };
        state.pending_relays = refresh.then(|| relays.to_vec());
        // A staged startup replacement still runs on the saved list, so its names stay
        // resolvable until the replacement is proved.
        crate::dns_integration::set_protected_relay_hosts(
            relays
                .iter()
                .chain(state.saved_names_for(relays))
                .map(|entry| entry.name.as_str()),
        );
        if !refresh {
            self.publish_relays(state, relays);
            return Ok(true);
        }
        // A retry of current named paths only happens after a failure or down.
        // Only the transports that can dial without resolving a name start now.
        self.publish_listed_udp(state, relays);
        match refresh_dns().into() {
            DnsRefresh::Ready(result) => self.finish_dns(generation, result),
            DnsRefresh::Blocking(refresh) => {
                self.queue_dns(DnsJob {
                    generation,
                    refresh,
                });
                Ok(true)
            }
        }
    }

    /// Keep synchronous protected name publication on other platforms.
    #[cfg(not(all(target_os = "linux", feature = "mesh-dns")))]
    fn install_relays<R: Into<DnsRefresh>>(
        &self,
        relays: &[RelayEntry],
        refresh_dns: impl FnOnce() -> R,
    ) -> io::Result<bool> {
        let mut state = lock(&self.state);
        // A list owed host DNS since the node left its own relay is refreshed even when it
        // looks unchanged. The debt is cleared only once an install settles, so a failed
        // refresh is retried by the next one, as Linux keeps `pending_relays`.
        if state.intended() == relays && state.left_own.is_none() {
            return Ok(true);
        }
        if state.is_own(relays) {
            // The own relay is an in-memory pipe: nothing for host DNS to resolve (#837).
            state.left_own = None;
            self.publish_relays(state, relays);
            return Ok(true);
        }
        #[cfg(feature = "mesh-dns")]
        crate::dns_integration::set_protected_relay_hosts(
            relays
                .iter()
                .chain(state.saved_names_for(relays))
                .map(|entry| entry.name.as_str()),
        );
        drop(state);
        let DnsRefresh::Ready(result) = refresh_dns().into();
        #[cfg(feature = "mesh-dns")]
        if result.is_err() {
            crate::dns_integration::set_protected_relay_hosts(
                lock(&self.state)
                    .relays
                    .iter()
                    .map(|entry| entry.name.as_str()),
            );
        }
        if !result? && !relays.is_empty() {
            return Ok(false);
        }
        let mut state = lock(&self.state);
        state.left_own = None;
        self.publish_relays(state, relays);
        Ok(true)
    }

    /// Queue at most one DNS job behind the current request. A busy resolver
    /// never holds the owner lock or the relay state lock.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn queue_dns(self: &Arc<Self>, job: DnsJob) {
        let Some(handle) = self.handle() else {
            let _ = self.finish_dns(
                job.generation,
                Err(io::Error::other("relay DNS runtime unavailable")),
            );
            return;
        };
        let mut state = lock(&self.state);
        if state.dns_generation != job.generation {
            return;
        }
        match &mut state.dns_queue {
            DnsQueue::Running(waiting) => {
                *waiting = Some(job);
                return;
            }
            DnsQueue::Idle => state.dns_queue = DnsQueue::Running(Some(job)),
        }
        let manager = Arc::downgrade(self);
        handle.spawn_blocking(move || {
            while let Some(current) = manager.upgrade() {
                let job = {
                    let mut state = lock(&current.state);
                    let DnsQueue::Running(waiting) = &mut state.dns_queue else {
                        break;
                    };
                    let Some(job) = waiting.take() else {
                        state.dns_queue = DnsQueue::Idle;
                        break;
                    };
                    job
                };
                drop(current);
                let result = (job.refresh)();
                if let Some(current) = manager.upgrade()
                    && let Err(error) = current.finish_dns(job.generation, result)
                {
                    tracing::warn!(%error, "relay: host DNS could not be updated");
                }
            }
        });
    }

    /// Publish the full relay list only after its own refresh passes. A cleanup
    /// error never restores withdrawn paths, and a later event can retry it.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn finish_dns(&self, generation: u64, result: io::Result<bool>) -> io::Result<bool> {
        let mut state = lock(&self.state);
        if state.dns_generation != generation {
            return Ok(false);
        }
        if matches!(result, Ok(true)) {
            state.dns_status = DnsStatus::Clean;
            if let Some(relays) = state.pending_relays.take() {
                self.publish_relays(state, &relays);
            }
            return Ok(true);
        }
        state.dns_status = DnsStatus::Deferred;
        if let Err(error) = &result {
            crate::dns_integration::set_protected_relay_hosts(
                state.relays.iter().map(|entry| entry.name.as_str()),
            );
            if !state.relays.is_empty() || state.pending_relays.as_ref().is_some_and(Vec::is_empty)
            {
                tracing::warn!(%error, "relay: DNS refresh deferred; applying listed UDP or withdrawal");
                return Ok(true);
            }
        }
        if state.relays.is_empty() {
            result
        } else {
            Ok(true)
        }
    }

    /// Publish only the listed UDP part of `full` while host DNS works on the rest. A list
    /// that must wait behind the saved list publishes nothing yet: the saved carriers keep
    /// running until the full list can be staged under the elimination rule.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn publish_listed_udp(&self, state: std::sync::MutexGuard<'_, State>, full: &[RelayEntry]) {
        if state.stages_behind_saved(full) {
            return;
        }
        self.commit_relays(state, numeric_udp_relays(full));
    }

    /// Publish a complete list. At startup, a list that differs from the saved one is staged
    /// and the saved list keeps running until the replacement is proved.
    fn publish_relays(&self, mut state: std::sync::MutexGuard<'_, State>, relays: &[RelayEntry]) {
        let relays = if state.stages_behind_saved(relays) {
            if state
                .startup_replacement
                .as_ref()
                .is_none_or(|pending| pending.relays != relays)
            {
                state.startup_replacement = Some(StartupReplacement {
                    relays: relays.to_vec(),
                    offer_at: None,
                });
            }
            state.saved_relays.clone()
        } else {
            state.startup_replacement = None;
            relays.to_vec()
        };
        self.commit_relays(state, relays);
    }

    /// Commit the available relay set and schedule its first work.
    fn commit_relays(&self, mut state: std::sync::MutexGuard<'_, State>, relays: Vec<RelayEntry>) {
        // Pairs installed while no relay was listed had no deadline; they get one now.
        let first_relays = state.relays.is_empty() && !relays.is_empty();
        if state.relays != relays {
            state.relays = relays;
            state.request_replacement();
            if state.relays.is_empty() {
                for pair in state.schedule.pairs.values_mut() {
                    pair.relayed = None;
                }
                state.recovery.clear();
            }
        }
        let pending: Vec<(NodeId, u64, Duration)> = if first_relays {
            let now = SystemTime::now();
            state
                .schedule
                .pairs
                .iter()
                .filter(|(_, pair)| pair.relayed.is_none())
                .map(|(node, pair)| {
                    let waited = now.duration_since(pair.installed).unwrap_or_default();
                    (*node, pair.generation, GRACE.saturating_sub(waited))
                })
                .collect()
        } else {
            Vec::new()
        };
        let has_pool = state.paths.is_some()
            || state.paths_starting.is_some()
            || state.retiring_paths.is_some();
        if (!has_pool && state.saved_relays.is_empty()) || state.relays.is_empty() {
            persist_list(&mut state);
        }
        drop(state);
        self.watch_network();
        self.start_paths();
        for (node, generation, wait) in pending {
            self.deadline(node, generation, wait);
        }
    }

    /// Stop pair paths after the node removes its mesh interface and private key.
    pub(super) fn mesh_down(&self) {
        #[cfg(target_os = "linux")]
        lock(&self.monitor).take();
        let retire = {
            let mut state = lock(&self.state);
            state.paths_generation = state.paths_generation.wrapping_add(1);
            state.paths_starting = None;
            state.starting = false;
            state.schedule.pairs.clear();
            state.schedule_initialized = false;
            state.recovery.clear();
            state.startup_replacement = None;
            state.direct_answers = None;
            #[cfg(target_os = "linux")]
            state.reflexive.clear();
            #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
            {
                state.dns_generation = state.dns_generation.wrapping_add(1);
                if state.dns_status == DnsStatus::Refreshing {
                    state.dns_status = DnsStatus::Deferred;
                }
                state.dns_queue.drop_waiting();
                let relays = std::mem::take(&mut state.relays);
                if state.pending_relays.is_none() && !relays.is_empty() {
                    state.pending_relays = Some(relays);
                }
            }
            if let Some(paths) = state.paths.take() {
                state.retiring_paths = Some(paths.running);
            }
            state.retiring_paths.is_some()
        };
        if retire {
            let state = self.state.clone();
            self.spawn(async move {
                let _serial = pool_turn(&state).await;
            });
        }
    }

    /// What this node's relay last saw as its mesh port's public address, for the candidate
    /// reply (#1085). `None` before any relay answered, after a failed answer and after the mesh
    /// stopped. Reading it takes the change mark too, under the same lock, so the reply is the
    /// news and no `mesh.changed` follows for it; an answer that lands after the read marks a
    /// change again.
    #[cfg(target_os = "linux")]
    pub(super) fn take_relay_reflexive(&self) -> Option<SocketAddr> {
        lock(&self.state).reflexive.take_for_reply()
    }

    /// Whether the relay-reflexive address changed since the last call, so the node tells the
    /// coordinator (`mesh.changed`) and it asks for candidates again (#1085).
    #[cfg(target_os = "linux")]
    pub(super) fn take_reflexive_change(&self) -> bool {
        lock(&self.state).reflexive.take_change()
    }

    /// Rebuild pair tokens from the node's newly committed mesh identity.
    pub(super) fn identity_changed(&self) {
        {
            let mut state = lock(&self.state);
            state.reidentify = state.paths.is_some();
            state.request_replacement();
        }
        self.start_paths();
    }

    /// Judge `node` once, `wait` from now (D81: one timer per installed peer, never repeated).
    fn deadline(&self, node: NodeId, generation: u64, wait: Duration) {
        let owner = self.owner.clone();
        let state = self.state.clone();
        self.spawn(async move {
            // sleep: this pair's one deadline.
            tokio::time::sleep(wait).await;
            judge(&owner, &state, node, generation, None).await;
            if let Some(pair) = lock(&state)
                .schedule
                .pairs
                .get_mut(&node)
                .filter(|pair| pair.generation == generation)
            {
                pair.install_grace_elapsed = true;
            }
        });
    }

    /// Run the relay role `list.serve` asks for, if any, and say how it went: its
    /// bound port, its stream entrance, or why its port could not be bound.
    fn set_role(&self, list: &RelayList, directory: Option<&std::path::Path>) -> SetListOutcome {
        let Some(serve) = &list.serve else {
            if let Some(role) = lock(&self.state).role.take() {
                // Fence first, without waiting: a later role may share this socket (#892 r10).
                role.relay.close_streams();
                self.spawn(role.relay.close());
            }
            return SetListOutcome::unchanged();
        };
        let mut state = lock(&self.state);
        if state.role_check.as_ref().is_some_and(|allowed| !allowed()) {
            let role = state.role.take();
            drop(state);
            drop(role);
            return SetListOutcome {
                accepted: false,
                ..SetListOutcome::unchanged()
            };
        }
        let revoked: HashSet<HostId> = serve
            .revoked
            .iter()
            .filter_map(|host| HostId::parse(host))
            .collect();
        if let Some(role) = state.role.as_mut()
            && role.name == serve.name
            && role.port == serve.port
        {
            let mut accepted = true;
            if role.leaf != serve.leaf || role.roots != serve.roots {
                // A renewed leaf or CA set: new handshakes get it, open connections keep theirs.
                let renewed = Credentials::from_pem(&serve.leaf, &serve.roots)
                    .and_then(|credentials| role.relay.set_credentials(credentials));
                if renewed.is_ok() {
                    role.leaf.clone_from(&serve.leaf);
                    role.roots.clone_from(&serve.roots);
                } else {
                    accepted = false;
                    tracing::warn!("relay: a renewed relay leaf was refused; keeping the old one");
                }
            }
            *role
                .revoked
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = revoked;
            role.relay.recheck();
            if !serve.websocket {
                role.bridge = None;
            } else if role.bridge.is_none() {
                role.bridge = self.open_bridge(&role.relay, directory);
            }
            return SetListOutcome {
                accepted,
                serving: role.relay.local_addr().ok().map(|address| address.port()),
                websocket: role.bridge.is_some(),
                bind_refused: None,
            };
        }
        // The order matters when the relay runs on a handed socket (D436, #892 r10): the old
        // relay is fenced off the shared socket here, synchronously, before its close is
        // spawned and before the new relay starts on another clone of the same socket.
        if let Some(old) = state.role.take() {
            old.relay.close_streams();
            self.spawn(old.relay.close());
        }
        let Ok(credentials) = Credentials::from_pem(&serve.leaf, &serve.roots) else {
            tracing::warn!("relay: the relay leaf was refused; not serving");
            return SetListOutcome {
                accepted: false,
                ..SetListOutcome::unchanged()
            };
        };
        let id = credentials
            .chain
            .first()
            .and_then(|leaf| infraternal_plugin_relay::tls::relay_id(leaf.as_ref()));
        let revoked = Arc::new(RwLock::new(revoked));
        let admission: Admission = {
            let revoked = revoked.clone();
            let allowed = state.role_check.clone();
            Arc::new(move |host| {
                allowed.as_ref().is_none_or(|allowed| allowed())
                    && !revoked
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&host)
            })
        };
        let Some(runtime) = self.handle() else {
            tracing::warn!("relay: no runtime; not serving");
            return SetListOutcome {
                accepted: false,
                ..SetListOutcome::unchanged()
            };
        };
        let _entered = runtime.enter();
        let source = *lock(&self.socket);
        match source.start(serve.port, credentials, admission) {
            Ok(relay) => {
                let port = relay.local_addr().ok().map(|address| address.port());
                tracing::info!(port = ?port, name = %serve.name, "relay: serving");
                let bridge = if serve.websocket {
                    self.open_bridge(&relay, directory)
                } else {
                    None
                };
                let websocket = bridge.is_some();
                state.role = Some(Role {
                    bridge,
                    relay,
                    id,
                    revoked,
                    name: serve.name.clone(),
                    port: serve.port,
                    leaf: serve.leaf.clone(),
                    roots: serve.roots.clone(),
                });
                SetListOutcome {
                    accepted: true,
                    serving: port,
                    websocket,
                    bind_refused: None,
                }
            }
            Err((refused, error)) => {
                // The relay is on by default, so a taken port is the likeliest way for it to be
                // missing; say what happened and the ways out, not only the OS error. Without
                // its socket unit the way out is reinstalling, never root (D436). The cause
                // also goes back in the reply, for the server's own journal.
                let error = error.map_or_else(String::new, |error| error.to_string());
                tracing::error!(
                    port = serve.port,
                    error = %error,
                    "relay: not serving: UDP port {} could not be used ({}); {}",
                    serve.port,
                    refused.reason(),
                    refused.fix()
                );
                SetListOutcome {
                    bind_refused: Some(refused),
                    ..SetListOutcome::unchanged()
                }
            }
        }
    }

    /// Attach the private stream entrance to this relay's existing forwarding table.
    fn open_bridge(
        &self,
        relay: &Relay,
        directory: Option<&std::path::Path>,
    ) -> Option<stream_bridge::Listener> {
        let runtime = self.handle()?;
        let _entered = runtime.enter();
        stream_bridge::Listener::bind(directory?, relay.stream_acceptor())
            .inspect_err(
                |error| tracing::warn!(kind = ?error.kind(), "relay: HTTPS entrance unavailable"),
            )
            .ok()
    }

    /// Start or reconcile the pool in the background. Relay names resolve outside the plugin lock.
    fn start_paths(&self) {
        if let Some(start) = begin_paths(&self.state) {
            self.spawn(run_paths(self.owner.clone(), self.state.clone(), start));
        }
        if let Some(offer_at) = lock(&self.state).arm_startup_replacement() {
            self.spawn(offer_startup_trial(
                self.owner.clone(),
                self.state.clone(),
                offer_at,
            ));
        }
    }

    /// Reports relay intent that still waits for host DNS: a named path not yet
    /// admitted, or a refresh that is running or deferred to a later event.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    pub(super) fn dns_pending(&self) -> bool {
        let state = lock(&self.state);
        state.pending_relays.is_some() || state.dns_status != DnsStatus::Clean
    }

    /// Whether any relay is listed, so a configuration needs relay deadlines at all.
    pub(super) fn has_relays(&self) -> bool {
        !lock(&self.state).relays.is_empty()
    }

    /// A complete configuration was accepted: release removed peers and give every new or
    /// changed peer its one relay deadline.
    ///
    /// `started` is when the chunk that completed it began to apply, so a handshake made
    /// while it applied counts as proof of the direct path; `counters` are the engine's
    /// counters read then. What counts as changed: for a relayed pair only its keys (they
    /// name its pair tokens), so the candidates and endpoint the coordinator republishes
    /// whenever it sees a NAT mapping move do not drop a working relay. For any other pair a
    /// change restarts its deadline unless it still has a live session (an idle direct pair
    /// shows no new handshake for up to two minutes, which is no failure). A node with no
    /// relay listed sets no deadline at all.
    pub(super) fn configured(
        &self,
        config: Option<&Config>,
        started: SystemTime,
        counters: Option<&CounterMap>,
    ) {
        self.configure_schedule(config, started, counters, false);
    }

    /// Seed relay deadlines from the retained mesh when the plugin restores lazily.
    pub(super) fn restore_schedule(&self) {
        {
            let state = lock(&self.state);
            if state.schedule_initialized || state.relays.is_empty() {
                return;
            }
        }
        let started = SystemTime::now();
        if let Ok(Some((config, counters))) =
            OwnerUpdater::new(self.owner.clone()).with_node(|node| {
                Ok(node
                    .config()
                    .filter(|_| node.active())
                    .cloned()
                    .map(|config| (config, node.counters().ok())))
            })
        {
            self.configure_schedule(Some(&config), started, counters.as_ref(), true);
        }
    }

    /// Apply one snapshot, keeping a restored snapshot from replacing a newer schedule.
    fn configure_schedule(
        &self,
        config: Option<&Config>,
        started: SystemTime,
        counters: Option<&CounterMap>,
        restored: bool,
    ) {
        let Some(config) = config else {
            return;
        };
        let (relays_listed, changes) = {
            let mut state = lock(&self.state);
            if restored && state.schedule_initialized {
                return;
            }
            state.schedule_initialized = true;
            let listed = !state.relays.is_empty();
            let changes = state
                .schedule
                .apply(config, started, SystemTime::now(), counters);
            for node in &changes.released {
                state.recovery.remove(node);
            }
            (listed, changes)
        };
        #[cfg(target_os = "linux")]
        self.watch_direct(Some(config));
        let paths = lock(&self.state)
            .paths
            .as_ref()
            .map(|paths| paths.running.clone());
        if let Some(paths) = paths {
            for node in changes.released {
                let paths = paths.clone();
                self.spawn(async move { paths.release(label(node)).await });
            }
            for (node, _peer) in changes.redirected {
                let (paths, owner, state, redirect_lock) = (
                    paths.clone(),
                    self.owner.clone(),
                    self.state.clone(),
                    self.redirect_lock.clone(),
                );
                // The caller holds no node lock. Redirect on the relay runtime so configuration
                // can return without waiting for the engine update.
                // Serialize and re-read the latest peer from `state.schedule.pairs` so rapid
                // snapshots can never install an older candidate list over a newer one (#580).
                self.spawn(async move {
                    let _serial = redirect_lock.lock().await;
                    let Some(peer) = lock(&state)
                        .schedule
                        .pairs
                        .get(&node)
                        .map(|pair| pair.peer.clone())
                    else {
                        return;
                    };
                    let mut updater = OwnerUpdater::new(owner);
                    if let Err(error) = paths.redirect(&mut updater, label(node), &peer).await {
                        tracing::warn!(peer = node.0, %error, "relay: could not take new addresses");
                    }
                });
            }
        }
        if !relays_listed {
            return;
        }
        if restored {
            {
                let mut state = lock(&self.state);
                for (node, generation) in &changes.due {
                    if let Some(pair) = state.schedule.pairs.get_mut(node)
                        && pair.generation == *generation
                    {
                        pair.install_grace_elapsed = true;
                    }
                }
            }
            let (owner, state) = (self.owner.clone(), self.state.clone());
            self.spawn(async move { race_paths(&owner, &state, started).await });
            return;
        }
        for (node, generation) in changes.due {
            self.deadline(node, generation, GRACE);
        }
    }

    /// Give relay paths the host bus and park until a wake or network change.
    pub(super) fn set_network_changes(&self, changes: NetworkChanges) {
        lock(&self.state).network_changes = Some(changes);
        if let Some(previous) = lock(&self.network_watcher).take() {
            previous.abort();
        }
        self.watch_network();
    }

    /// Listen once the node has a usable relay list.
    fn watch_network(&self) {
        let changes = {
            let state = lock(&self.state);
            if state.relays.is_empty() {
                return;
            }
            state.network_changes.clone()
        };
        let Some(changes) = changes else {
            return;
        };
        let mut watcher = lock(&self.network_watcher);
        if watcher.is_some() {
            return;
        }
        let mut events = changes.subscribe();
        if let Some(handle) = self.handle() {
            let (owner, state) = (self.owner.clone(), self.state.clone());
            *watcher = Some(
                handle
                    .spawn(async move {
                        while let Some(event) = events.recv().await {
                            if event.kind.is_recovery_trigger() {
                                let (owner, state) = (owner.clone(), state.clone());
                                spawn(
                                    async move { race_paths(&owner, &state, event.wall_at).await },
                                );
                            }
                        }
                    })
                    .abort_handle(),
            );
        }
    }

    /// The relay and carrier selected for this pair. A connected standby alone does not
    /// establish that the pair uses a relay.
    pub(super) fn active_relay(&self, node: NodeId) -> Option<(String, &'static str)> {
        let state = lock(&self.state);
        let paths = state.paths.as_ref()?;
        let (slot, transport) = paths.running.active_carrier(label(node))?;
        let name = paths.running.relay_name(slot)?;
        Some((name, transport))
    }

    /// The relays this node knows, the role it serves and its relayed pairs, for
    /// `mesh.status` and `relay status`.
    pub(super) fn status(&self) -> serde_json::Value {
        let state = lock(&self.state);
        let relayed: Vec<serde_json::Value> = state
            .schedule
            .pairs
            .iter()
            .filter_map(|(node, pair)| {
                let reason = pair.relayed?;
                let paths = state.paths.as_ref()?;
                let (slot, _) = paths.running.active_carrier(label(*node))?;
                let via = paths.running.relay_name(slot);
                Some(serde_json::json!({
                    "node": node.0,
                    "via": via,
                    "warm_standby": state.paths.as_ref().is_some_and(|paths|
                        paths.running.warm_standby(label(*node))),
                    "because": reason.sentence(),
                }))
            })
            .collect();
        serde_json::json!({
            "relays": state.relays.iter().map(|relay| {
                let transport = state.paths.as_ref().and_then(|paths| {
                    paths.running.transport_named(&relay.name)
                });
                serde_json::json!({
                    "name": relay.name,
                    "port": relay.port,
                    "connected": transport.is_some(),
                    "transport": transport,
                })
            }).collect::<Vec<_>>(),
            "serving": state.role.as_ref().map(|role| serde_json::json!({
                "name": role.name,
                "port": role.relay.local_addr().ok().map(|address| address.port()),
                "hosts": role.relay.stats().hosts,
                "links": role.relay.stats().links,
                // Counters only, never per-pair records (D402 Q8).
                "forwarded": role.relay.stats().forwarded,
                "dropped": role.relay.stats().dropped,
            })),
            "relayed": relayed,
            // Data-path counters of the relay paths, while they run: what went through a relay,
            // and what could not (no link yet, or too large for the relay's DATAGRAM size).
            "paths": state.paths.as_ref().map(|paths| {
                let carried = paths.running.stats();
                serde_json::json!({
                    "sent": carried.sent,
                    "received": carried.received,
                    "unlinked": carried.unlinked,
                    "too_large": carried.too_large,
                    "probes_sent": carried.probes_sent,
                })
            }),
        })
    }
}

/// What one start of the relay paths runs with.
struct PathsStart {
    relays: Vec<RelayEntry>,
    generation: u64,
    identity: PathsIdentity,
    /// The current paths belong to a former mesh identity.
    reidentify: bool,
}

/// Commit only a list that is safe to start with after a process exit.
fn persist_list(state: &mut State) {
    // The own relay lives only as long as the role; after a restart the coordinator sends
    // the role again, so the saved list stays empty.
    let relays = if state.own_relay.is_some() {
        Vec::new()
    } else {
        state.relays.clone()
    };
    if state.saved_relays == relays || state.relay_directory.is_none() {
        return;
    }
    let list = RelayList {
        relays,
        serve: None,
    };
    if let Some(directory) = &state.relay_directory {
        match crate::relay_list::save(directory, &list) {
            Ok(()) => {
                state.saved_relays = list.relays;
                if let Some(paths) = &state.paths {
                    paths.running.record_saved_list();
                }
            }
            Err(error) => tracing::warn!(%error, "mesh: could not save the relay list"),
        }
    }
}

/// A relay named only for TLS can use its configured QUIC address without a lookup.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
fn requires_host_dns(relays: &[RelayEntry]) -> bool {
    relays
        .iter()
        .any(|relay| relay.listed_ipv4().is_none() || relay.websocket)
}

/// Whether the relay paths should start now, and with what.
///
/// The pool starts when a pair first requests a relay. Ordinary list changes reuse it.
/// Withdrawal and identity changes close it. A node whose pairs stay direct skips relay
/// keepalives (D81), and its first relayed pair waits for a QUIC handshake after install grace.
fn begin_paths(state: &Arc<Mutex<State>>) -> Option<PathsStart> {
    // One guard for both: a list applied between reading the identity and reserving the
    // start would pair the new relays with the old identity.
    let mut state = lock(state);
    let identity = match state.own_relay.clone() {
        Some(own) => PathsIdentity::OwnRelay(own),
        None => PathsIdentity::Leaf(
            CREDENTIALS
                .get()
                .cloned()
                .or_else(|| test_credentials(None))?,
        ),
    };
    state.begin_paths(identity)
}

/// Start the relay paths now if [`begin_paths`] says so, from inside a relay task. A plain
/// function on purpose: `run_paths` spawns `judge`, and `judge` calling `run_paths` directly
/// would make the two futures contain each other's types.
fn start_paths_now(owner: Arc<SharedOwner>, state: Arc<Mutex<State>>) {
    arm_startup_trial(&owner, &state);
    if let Some(start) = begin_paths(&state) {
        spawn(run_paths(owner, state, start));
    }
}

/// Wake once during an active recovery to let a replayed list get a dial.
fn arm_startup_trial(owner: &Arc<SharedOwner>, state: &Arc<Mutex<State>>) {
    let Some(offer_at) = lock(state).arm_startup_replacement() else {
        return;
    };
    spawn(offer_startup_trial(owner.clone(), state.clone(), offer_at));
}

/// A new replay, mesh-down or early carrier can supersede this deadline.
async fn offer_startup_trial(owner: Arc<SharedOwner>, state: Arc<Mutex<State>>, offer_at: Instant) {
    // sleep: give the last proved list one short attempt before trying the replay.
    tokio::time::sleep_until(offer_at).await;
    let offered = {
        let mut state = lock(&state);
        if state
            .startup_replacement
            .as_ref()
            .is_none_or(|replacement| replacement.offer_at != Some(offer_at))
        {
            return;
        }
        if state.needs_carrier() {
            state.offer_startup_replacement()
        } else {
            if let Some(replacement) = &mut state.startup_replacement {
                replacement.offer_at = None;
            }
            false
        }
    };
    if offered {
        start_paths_now(owner, state);
    }
}

/// Take the node's next pool transition and shut down any pending mesh-down pool first.
async fn pool_turn(state: &Mutex<State>) -> tokio::sync::OwnedMutexGuard<()> {
    let lifecycle = lock(state).pool_lifecycle.clone();
    let serial = lifecycle.lock_owned().await;
    let retiring = lock(state).retiring_paths.take();
    if let Some(paths) = retiring {
        paths.shutdown(false).await;
    }
    serial
}

/// Give restored or waking pairs one bounded relay attempt during direct recovery.
/// On expiry, release race shims still waiting for a link and park the pool if no pair needs it.
async fn race_paths(owner: &Arc<SharedOwner>, state: &Arc<Mutex<State>>, started: SystemTime) {
    let pairs: Vec<_> = {
        let mut state = lock(state);
        if state.relays.is_empty() {
            return;
        }
        let pairs: Vec<_> = state
            .schedule
            .pairs
            .iter()
            .filter(|(node, pair)| {
                pair.relayed.is_none()
                    && state.recovery.get(node).is_none_or(|request| {
                        request.generation != pair.generation
                            || request.path == PublishedPath::Direct
                            || request.parked_race
                    })
            })
            .map(|(node, pair)| (*node, pair.generation))
            .collect();
        for (node, generation) in &pairs {
            let mut request = Recovery::new(*generation, Reason::RecoveryRace, true);
            request.race_started = Some(started);
            state.recovery.insert(*node, request);
        }
        pairs
    };
    start_paths_now(owner.clone(), state.clone());
    if pairs.is_empty() {
        return;
    }
    for (node, generation) in &pairs {
        let (owner, state, node, generation) = (owner.clone(), state.clone(), *node, *generation);
        spawn(async move { attach_relay(&owner, &state, node, generation).await });
    }
    // sleep: one recovery race expires without traffic or a path winner.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (running, retired, release) = {
        let mut state = lock(state);
        let running = state.paths.as_ref().map(|paths| paths.running.clone());
        let mut release = Vec::new();
        for (node, generation) in pairs {
            if let Some(paths_generation) = state.paths.as_ref().map(|paths| paths.generation) {
                refresh_path(&mut state, node, paths_generation);
            }
            if state.recovery.get(&node).is_some_and(|request| {
                request.race_started == Some(started)
                    && request.generation == generation
                    && !matches!(request.path, PublishedPath::Relay(_))
            }) {
                if let Some(endpoint) = state.recovery.get_mut(&node).and_then(Recovery::park_race)
                {
                    release.push((node, endpoint));
                }
            } else if let Some(request) = state.recovery.get_mut(&node)
                && request.race_started == Some(started)
            {
                request.race_started = None;
            }
        }
        let retired = !state
            .recovery
            .values()
            .any(|request| request.path != PublishedPath::Direct && !request.parked_race);
        if retired {
            state.retire_start();
            if let Some(paths) = state.paths.take() {
                state.retiring_paths = Some(paths.running);
            }
        }
        (running, retired, release)
    };
    if retired {
        let _serial = pool_turn(state).await;
    } else if let Some(paths) = running {
        for (node, endpoint) in release {
            paths.release_if(label(node), endpoint).await;
        }
    }
}

/// Keep only listed UDP paths while DNS is unavailable. The original name stays
/// on each entry for relay certificate and pair-token verification.
#[cfg(all(target_os = "linux", feature = "mesh-dns"))]
fn numeric_udp_relays(relays: &[RelayEntry]) -> Vec<RelayEntry> {
    relays
        .iter()
        .filter(|relay| relay.listed_ipv4().is_some())
        .cloned()
        .map(|mut relay| {
            relay.websocket = false;
            relay
        })
        .collect()
}

/// Reconcile a live pool in place. An identity rebuild or withdrawal shuts it down before
/// another pool can start.
async fn run_paths(owner: Arc<SharedOwner>, state: Arc<Mutex<State>>, start: PathsStart) {
    let PathsStart {
        relays,
        generation,
        identity,
        reidentify,
    } = start;
    let _starting = Starting {
        state: state.clone(),
        generation,
    };
    // The own relay is a pipe in this process: there is no name to look up.
    let own = matches!(identity, PathsIdentity::OwnRelay(_));
    let specs = if own {
        Vec::new()
    } else {
        resolve(&relays).await
    };
    let _serial = pool_turn(&state).await;
    if relays.is_empty() {
        let old = {
            let mut state = lock(&state);
            if !state.matches_start(generation, &relays) {
                return;
            }
            // No relay is left to refresh or withdraw the relay's answer, so stop reporting it
            // (#1085); a mapping nobody sees any more must not stay in the candidate list.
            #[cfg(target_os = "linux")]
            state.reflexive.clear();
            state.paths.take()
        };
        if let Some(old) = old {
            old.running.shutdown(true).await;
        }
        return;
    }
    // Keep the live paths and their registrations through resolution and setup. A failed
    // replacement leaves both the engine endpoint and the manager's path state usable.
    if specs.is_empty() && !own {
        tracing::warn!("relay: no transport is reachable for the listed relays");
        return;
    }
    let old_identity = {
        let mut state = lock(&state);
        if state.paths_generation != generation {
            return;
        }
        if state.rebuilds_pool(reidentify, own) {
            state.reidentify = false;
            state.paths.take()
        } else {
            if let Some(paths) = state.paths.as_ref() {
                paths.running.replace_relays(specs);
                state.resolved_relays = relays;
                return;
            }
            None
        }
    };
    if let Some(old) = old_identity {
        old.running.shutdown(false).await;
    }
    let start = paths_starter(identity, specs);
    let started = {
        let mut owner = owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !lock(&state).matches_start(generation, &relays) {
            return;
        }
        let Ok(node) = owner.node() else {
            return;
        };
        let (Ok(secret), Some(port)) = (node_pair_secret(node), node.listen_port()) else {
            return;
        };
        // Check the generation and publish the pool in one turn before its drivers
        // can outlive this generation. The lifecycle guard already retired its predecessor.
        let mut locked = lock(&state);
        if locked.paths_generation != generation {
            return;
        }
        let probes = node.direct_probes().and_then(|(probes, answers)| {
            if let Some(answers) = answers {
                locked.direct_answers = Some(Arc::new(tokio::sync::Mutex::new(answers)));
            }
            locked
                .direct_answers
                .clone()
                .map(|answers| (probes, answers))
        });
        let (events, queue) = tokio::sync::mpsc::channel(256);
        start(secret, port, events)
            .map(|paths| match probes {
                Some((probes, answers)) => paths.with_retained_direct_probes(probes, answers),
                _ => paths,
            })
            .map(|paths| match locked.network_changes.as_ref() {
                Some(changes) => paths.with_network_changes(changes),
                None => paths,
            })
            .map(|paths| {
                if !locked.saved_relays.is_empty() && locked.saved_relays != relays {
                    paths.prove_startup_replacement();
                }
                locked.resolved_relays = relays;
                locked.paths = Some(Paths {
                    running: Arc::new(paths),
                    generation,
                    own,
                });
                (queue, take_rejudges(&mut locked), port)
            })
    };
    let Ok((mut queue, rejudge, port)) = started else {
        tracing::warn!("relay: the relay paths could not start");
        return;
    };
    // Each relay that comes up is asked where it sees this node's mesh port (#1085). The own
    // relay is a pipe in this process and has no address to observe from.
    #[cfg(target_os = "linux")]
    let observer = if own {
        None
    } else {
        match crate::seam::Seam::open(port) {
            Ok(seam) => Some(Arc::new(relay_path::Observer::new(seam))),
            Err(error) => {
                tracing::warn!(%error, "relay: this node's public address cannot be observed");
                None
            }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let _ = port;
    for (node, pair_generation, _) in rejudge {
        let owner = owner.clone();
        let state = state.clone();
        spawn(async move {
            attach_relay(&owner, &state, node, pair_generation).await;
        });
    }
    let events_state = state.clone();
    spawn(async move {
        while let Some(event) = queue.recv().await {
            #[cfg(target_os = "linux")]
            if let (Event::RelayUp { relay }, Some(observer)) = (event, observer.as_ref()) {
                let started = {
                    let mut state = lock(&events_state);
                    let running = state
                        .paths
                        .as_ref()
                        .filter(|paths| paths.generation == generation)
                        .map(|paths| paths.running.clone());
                    running.map(|running| (running, state.reflexive.begin()))
                };
                if let Some((running, attempt)) = started {
                    spawn(observe_reflexive(
                        running,
                        observer.clone(),
                        events_state.clone(),
                        relay,
                        generation,
                        attempt,
                    ));
                }
            }
            match event {
                Event::Active { peer, .. } => {
                    let node = NodeId(u64::from_be_bytes(std::array::from_fn(|index| {
                        peer.0[8 + index]
                    })));
                    let reconcile = {
                        let mut state = lock(&events_state);
                        refresh_path(&mut state, node, generation);
                        state.paths.as_ref().is_some_and(|paths| {
                            paths.generation == generation
                                && paths.running.active_carrier(peer).is_some()
                        }) && state.offer_startup_replacement()
                    };
                    if reconcile {
                        start_paths_now(owner.clone(), events_state.clone());
                    }
                }
                Event::CarriersChanged | Event::RelayUp { .. } => {
                    let state = events_state.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut state = lock(&state);
                        if state.relays == state.resolved_relays
                            && state.paths.as_ref().is_some_and(|paths| {
                                paths.generation == generation && paths.running.handoff_proved()
                            })
                        {
                            persist_list(&mut state);
                        }
                    })
                    .await;
                }
                Event::RelayDown { .. } => {}
            }
        }
    });
}

/// Starts the relay paths for one identity, once the node's pair secret and port are known.
type PathsStarter = Box<
    dyn FnOnce(
            relay_path::PairSecret,
            u16,
            tokio::sync::mpsc::Sender<Event>,
        ) -> io::Result<RelayPaths>
        + Send,
>;

/// Build the start of the relay paths for `identity`: QUIC with the HTTPS fallback for an
/// enrolled leaf, or the single in-memory carrier into this process's own relay role.
fn paths_starter(identity: PathsIdentity, specs: Vec<relay_path::RelaySpec>) -> PathsStarter {
    match identity {
        PathsIdentity::Leaf(credentials) => {
            let fallback = credentials()
                .ok()
                .and_then(|host| host.websocket)
                .map(|open| {
                    let credentials = credentials.clone();
                    TcpFallback::leaf(
                        open,
                        Arc::new(move || credentials()?.credentials().try_into()),
                    )
                });
            let client_config = move || {
                credentials()
                    .map(HostLeaf::credentials)
                    .and_then(infraternal_plugin_relay::tls::client_config)
            };
            Box::new(move |secret, port, events| {
                RelayPaths::start_with_fallback(
                    secret,
                    port,
                    specs,
                    client_config,
                    fallback,
                    events,
                )
            })
        }
        PathsIdentity::OwnRelay(own) => Box::new(move |secret, port, events| {
            Ok(RelayPaths::start_own_relay(
                secret,
                port,
                own.entry.name.clone(),
                own.open(),
                events,
            ))
        }),
    }
}

/// Read this node's static mesh secret as a relay [`relay_path::PairSecret`] (D402 Q8).
#[cfg(target_os = "linux")]
fn node_pair_secret(node: &crate::node::Node) -> io::Result<relay_path::PairSecret> {
    node.relay_pair_secret()
}

/// Read this Mac node's static mesh secret as a relay [`relay_path::PairSecret`] (D402 Q8).
#[cfg(target_os = "macos")]
fn node_pair_secret(node: &crate::node::Node) -> io::Result<relay_path::PairSecret> {
    let key = node.relay_private_key()?;
    relay_path::PairSecret::from_private(&key)
}

/// The deadline of one installed peer: relay it if it has had no handshake since then, or
/// at once on an explicit failure or when replacing paths for a previously relayed peer.
async fn judge(
    owner: &Arc<SharedOwner>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    generation: u64,
    reason: Option<Reason>,
) {
    let pair = {
        let state = lock(state);
        let Some(pair) = state
            .schedule
            .pairs
            .get(&node)
            .filter(|pair| pair.generation == generation)
        else {
            return;
        };
        if pair.relayed.is_some() {
            return;
        }
        pair.clone()
    };
    let failed = reason.is_some() || {
        let mut owner = owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(node) = owner.node() else {
            return;
        };
        let Ok(counters) = node.counters() else {
            return;
        };
        relay_path::direct_failed(counters.get(&active_key(&pair.peer)), pair.installed)
    };
    if !failed {
        return;
    }
    request_relay(
        owner,
        state,
        node,
        generation,
        reason.unwrap_or(Reason::NoHandshake),
        false,
    )
    .await;
}

/// Record a failed link check or install deadline, then try setup once.
async fn request_relay(
    owner: &Arc<SharedOwner>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    generation: u64,
    reason: Reason,
    notify: bool,
) {
    let notify = {
        let mut state = lock(state);
        if state.relays.is_empty()
            || state.attaching.contains_key(&node)
            || !state
                .schedule
                .pairs
                .get(&node)
                .is_some_and(|pair| pair.generation == generation && pair.relayed.is_none())
        {
            return;
        }
        let request = state
            .recovery
            .entry(node)
            .or_insert_with(|| Recovery::new(generation, reason, notify));
        if request.generation != generation || request.path == PublishedPath::Direct {
            *request = Recovery::new(generation, reason, notify);
        }
        request.notify |= notify;
        if !request.attempt(Instant::now()) {
            return;
        }
        request.notify
    };
    #[cfg(target_os = "linux")]
    if notify {
        notify_peer(owner, state, node, generation);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = notify;
    attach_relay(owner, state, node, generation).await;
}

/// Rebuild the notice from the current configuration and relay list on each attempt.
#[cfg(target_os = "linux")]
fn notify_peer(owner: &Arc<SharedOwner>, state: &Mutex<State>, node: NodeId, generation: u64) {
    let (sender, relay) = {
        let state = lock(state);
        let (Some(sender), Some(relay)) = (&state.wake_sender, state.relays.first()) else {
            return;
        };
        (sender.clone(), relay.name.clone())
    };
    let wake = OwnerUpdater::new(owner.clone()).with_node(|owner| {
        let config = owner.config().ok_or(io::ErrorKind::NotConnected)?;
        let local_key = config.local_key.ok_or(io::ErrorKind::NotConnected)?;
        let policy = config
            .peers
            .get(&node)
            .filter(|policy| policy.has_network_access())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let key = policy.peer.active_key();
        let secret = node_pair_secret(owner)?;
        let token = secret
            .token(&key, &relay)
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(infraternal_protocol::RelayWake {
            pair: infraternal_mesh_node::relay_wake::pair_selector(local_key, key),
            session: token.0,
        })
    });
    if let Ok(wake) = wake
        && lock(state)
            .schedule
            .pairs
            .get(&node)
            .is_some_and(|pair| pair.generation == generation)
    {
        let _ = sender.send(wake);
    }
}

/// Advance pending work on an outbound sample. The backoff sets a time for
/// the next eligible sample, so an idle pair never wakes to retry.
#[cfg(target_os = "linux")]
fn retry_on_traffic(owner: &Arc<SharedOwner>, state: &Arc<Mutex<State>>, node: NodeId) -> bool {
    let attempt = {
        let mut state = lock(state);
        if let Some(generation) = state.paths.as_ref().map(|paths| paths.generation) {
            refresh_path(&mut state, node, generation);
        }
        let Some(request) = state.recovery.get(&node) else {
            return false;
        };
        if request.path == PublishedPath::Direct {
            return false;
        }
        (request.path == PublishedPath::Pending && Instant::now() >= request.next_attempt)
            .then_some((request.generation, request.reason))
    };
    if let Some((generation, reason)) = attempt {
        let owner = owner.clone();
        let state = state.clone();
        spawn(async move {
            request_relay(&owner, &state, node, generation, reason, false).await;
        });
    }
    true
}

/// Start paths if needed, or register the pair with the current instance.
async fn attach_relay(
    owner: &Arc<SharedOwner>,
    state: &Arc<Mutex<State>>,
    node: NodeId,
    generation: u64,
) {
    arm_startup_trial(owner, state);
    let (peer, paths, race_started) = {
        let state = lock(state);
        let Some(pair) = state
            .schedule
            .pairs
            .get(&node)
            .filter(|pair| pair.generation == generation)
        else {
            return;
        };
        let Some(request) = state.recovery.get(&node).filter(|request| {
            request.generation == pair.generation
                && request.path == PublishedPath::Pending
                && !request.parked_race
        }) else {
            return;
        };
        if pair.relayed.is_some() {
            return;
        }
        let paths = state.paths.as_ref().map(|paths| paths.running.clone());
        (pair.peer.clone(), paths, request.race_started)
    };
    let Some(paths) = paths else {
        start_paths_now(owner.clone(), state.clone());
        return;
    };
    let _attaching = {
        let mut current = lock(state);
        if current.attaching.get(&node) == Some(&generation)
            || !current
                .schedule
                .pairs
                .get(&node)
                .is_some_and(|pair| pair.generation == generation && pair.relayed.is_none())
        {
            return;
        }
        current.attaching.insert(node, generation);
        Attaching {
            state,
            node,
            generation,
        }
    };
    let mut updater = OwnerUpdater(owner.clone(), race_started);
    match paths
        .relay_with_endpoint(&mut updater, label(node), &peer)
        .await
    {
        Ok(endpoint) => {
            record_registration(&paths, state, node, generation, race_started, endpoint).await;
        }
        Err(error) => tracing::warn!(kind = ?error.kind(), "relay: could not set up the pair"),
    }
}

/// Release the slot on completion or when a replaced configuration cancels the task.
struct Attaching<'a> {
    state: &'a Mutex<State>,
    node: NodeId,
    generation: u64,
}

impl Drop for Attaching<'_> {
    fn drop(&mut self) {
        let mut state = lock(self.state);
        if state.attaching.get(&self.node) == Some(&self.generation) {
            state.attaching.remove(&self.node);
        }
    }
}

/// Carry failed pairs across replacements without rearming their install deadlines.
fn take_rejudges(state: &mut State) -> Vec<(NodeId, u64, Reason)> {
    state.recovery.retain(|node, request| {
        request.path != PublishedPath::Direct
            && state
                .schedule
                .pairs
                .get(node)
                .is_some_and(|pair| pair.generation == request.generation)
    });
    state
        .schedule
        .pairs
        .iter_mut()
        .filter_map(|(node, pair)| {
            if let Some(reason) = pair.relayed.take() {
                state
                    .recovery
                    .entry(*node)
                    .or_insert_with(|| Recovery::new(pair.generation, reason, false));
            }
            let request = state.recovery.get_mut(node)?;
            if request.parked_race {
                return None;
            }
            request.endpoint = None;
            request.path = PublishedPath::Pending;
            Some((*node, pair.generation, request.reason))
        })
        .collect()
}

/// Record the shim identity so late events cannot change a replacement pair.
async fn record_registration(
    paths: &RelayPaths,
    state: &Mutex<State>,
    node: NodeId,
    generation: u64,
    race_started: Option<SystemTime>,
    endpoint: SocketAddr,
) {
    let current = {
        let mut state = lock(state);
        let paths_generation = state
            .paths
            .as_ref()
            .filter(|current| std::ptr::eq(current.running.as_ref(), paths))
            .map(|current| current.generation);
        match (state.recovery.get_mut(&node), paths_generation) {
            (Some(request), Some(paths_generation))
                if request.generation == generation
                    && !request.parked_race
                    && request.race_started == race_started =>
            {
                request.endpoint = Some(endpoint);
                // A link can publish while the registration future is still returning.
                refresh_path(&mut state, node, paths_generation);
                true
            }
            _ => false,
        }
    };
    if !current {
        paths.release_if(label(node), endpoint).await;
    }
}

/// Apply live path state only for the current paths instance and pair registration.
fn refresh_path(state: &mut State, node: NodeId, paths_generation: u64) {
    let Some(paths) = state
        .paths
        .as_ref()
        .filter(|paths| paths.generation == paths_generation)
    else {
        return;
    };
    let Some(request) = state.recovery.get_mut(&node) else {
        return;
    };
    let Some(pair) = state
        .schedule
        .pairs
        .get_mut(&node)
        .filter(|pair| pair.generation == request.generation)
    else {
        return;
    };
    let Some(path) = request
        .endpoint
        .and_then(|endpoint| paths.running.published_path(label(node), endpoint))
    else {
        return;
    };
    if request.path != path
        && let PublishedPath::Relay(_) = path
    {
        tracing::info!(because = request.reason.sentence(), "relay: pair linked");
    }
    request.path = path;
    pair.relayed = match path {
        PublishedPath::Relay(_) => Some(request.reason),
        PublishedPath::Direct | PublishedPath::Pending => None,
    };
}

/// Run `future` on the runtime of the task calling it (always the relay runtime here).
fn spawn(future: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(future);
    }
}

/// Only a socket bound where the relay's socket unit binds it is kept (#801 L1 d).
#[cfg(test)]
mod handed_socket_tests {
    #![allow(clippy::unwrap_used)]
    use super::check_relay_address;
    use std::net::SocketAddr;

    /// The unit's address passes; an unbound socket, a loopback or single-address socket, an
    /// IPv6 socket and another port are refused, as is a configured port of zero.
    #[test]
    fn only_the_relay_units_address_is_kept() {
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        assert!(check_relay_address(at("0.0.0.0:3479"), 3479).is_ok());
        for refused in [
            "0.0.0.0:0",
            "127.0.0.1:3479",
            "192.0.2.7:3479",
            "[::]:3479",
            "0.0.0.0:3480",
        ] {
            assert!(
                check_relay_address(at(refused), 3479).is_err(),
                "{refused} was kept"
            );
        }
        assert!(check_relay_address(at("0.0.0.0:0"), 0).is_err());
    }
}

#[cfg(test)]
mod tests {
    //! Labels and reasons; the role and paths run in the namespace proof and relay tests.
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;

    /// A pair fixture for manager state transitions that do not need a live data plane.
    pub(super) fn pair(generation: u64, relayed: Option<Reason>) -> Pair {
        Pair {
            peer: Peer {
                key: crate::policy::model::PublicKey([1; 32]),
                previous_key: None,
                previous_active: false,
                addresses: crate::policy::model::Addresses {
                    ipv4: "10.254.0.2".parse().expect("IPv4 fixture"),
                    ipv6: "fd01::2".parse().expect("IPv6 fixture"),
                },
                endpoint: None,
                candidates: Vec::new(),
                ipv4_only: false,
                side_port: false,
            },
            installed: SystemTime::now(),
            install_grace_elapsed: false,
            relayed,
            generation,
        }
    }

    /// A pair label depends only on the node id, and different nodes get different labels.
    #[test]
    fn labels_are_stable_and_distinct_per_node() {
        assert_eq!(label(NodeId(7)), label(NodeId(7)));
        assert_ne!(label(NodeId(7)), label(NodeId(8)));
        assert_eq!(label(NodeId(1)).0[15], 1);
    }

    /// A replay starts no timer until a pair is recovering. Only that attempt gets a deadline.
    #[test]
    fn a_startup_replay_waits_for_recovery_and_arms_once() {
        let mut state = State {
            startup_replacement: Some(StartupReplacement {
                relays: Vec::new(),
                offer_at: None,
            }),
            ..State::default()
        };
        assert!(state.arm_startup_replacement().is_none());
        state
            .recovery
            .insert(NodeId(1), Recovery::new(1, Reason::RecoveryRace, true));
        let before = Instant::now();
        let deadline = state
            .arm_startup_replacement()
            .expect("active race arms the trial");
        assert!(deadline.duration_since(before) >= Duration::from_millis(500));
        assert!(state.arm_startup_replacement().is_none());
    }

    /// An expired race does no idle work. The next app packet can reopen the attempt.
    #[test]
    fn expired_race_waits_for_application_traffic() {
        let node = NodeId(2);
        let mut state = State {
            relays: vec![RelayEntry {
                name: "relay.test".into(),
                port: 443,
                addresses: vec![Ipv4Addr::LOCALHOST.into()],
                websocket: false,
            }],
            ..State::default()
        };
        state.schedule.pairs.insert(node, pair(1, None));
        let mut request = Recovery::new(1, Reason::RecoveryRace, true);
        assert!(request.park_race().is_none());
        state.recovery.insert(node, request);
        let credentials: CredentialSource = Arc::new(|| Err(io::ErrorKind::NotConnected.into()));
        assert!(
            state
                .begin_paths(PathsIdentity::Leaf(credentials.clone()))
                .is_none()
        );
        assert_eq!(
            take_rejudges(&mut state),
            Vec::<(NodeId, u64, Reason)>::new()
        );
        assert!(
            state
                .recovery
                .get_mut(&node)
                .unwrap()
                .attempt(Instant::now())
        );
        assert!(
            state
                .begin_paths(PathsIdentity::Leaf(credentials))
                .is_some()
        );
    }

    /// The server's node as the relay manager sees it once its role serves and no relay is
    /// listed: its own relay is the one entry it runs on (#837).
    fn own_relay_state() -> State {
        let own = OwnRelay {
            entry: RelayEntry {
                name: "relay.test".into(),
                port: 443,
                addresses: Vec::new(),
                websocket: true,
            },
            acceptor: StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true)),
            host: HostId([7; 16]),
        };
        State {
            relays: vec![own.entry.clone()],
            own_relay: Some(own),
            ..State::default()
        }
    }

    /// A node on its own relay starts its paths with no host leaf: the server's node has
    /// none, and before #837 it could therefore never relay a pair.
    #[test]
    fn a_node_on_its_own_relay_starts_paths_without_a_host_leaf() {
        let node = NodeId(3);
        let state = Arc::new(Mutex::new(own_relay_state()));
        {
            let mut state = lock(&state);
            state.schedule.pairs.insert(node, pair(1, None));
            let mut request = Recovery::new(1, Reason::NoHandshake, false);
            assert!(request.attempt(Instant::now()));
            state.recovery.insert(node, request);
        }
        let start = begin_paths(&state).expect("a pending pair starts the own relay");
        assert!(matches!(start.identity, PathsIdentity::OwnRelay(_)));
        assert_eq!(start.relays, lock(&state).relays);
    }

    /// The own relay exists only while the coordinator sends the role, so it is never saved
    /// as a list a restarted node would dial.
    #[test]
    fn the_own_relay_is_never_saved() {
        let directory = std::env::temp_dir().join(format!(
            "infraternal-own-relay-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut state = own_relay_state();
        state.relay_directory = Some(directory.clone());
        persist_list(&mut state);
        assert_eq!(state.saved_relays, Vec::new());
        assert_eq!(crate::relay_list::load(&directory), RelayList::default());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A relay list that lists `relays` and serves a relay role on any free port, as the
    /// coordinator sends it to the server's own node.
    #[cfg(feature = "test-support")]
    fn serving(relays: Vec<RelayEntry>) -> RelayList {
        use infraternal_plugin_relay::testing::{Authority, Purpose};
        let mut ca = Authority::new();
        let (leaf, key) = ca.issue_pem(Purpose::Relay("relay.example.org"));
        RelayList {
            relays,
            serve: Some(crate::relay_list::ServeRelay {
                websocket: false,
                name: "relay.example.org".into(),
                port: 0,
                leaf: format!("{leaf}{key}"),
                roots: vec![ca.pem()],
                revoked: Vec::new(),
            }),
        }
    }

    /// A relay manager with no mesh node yet.
    #[cfg(feature = "test-support")]
    fn bare_manager() -> Arc<RelayManager> {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        RelayManager::new(owner, &RelayList::default())
    }

    /// #1085: stopping the mesh forgets the address and tells the coordinator, once.
    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[test]
    fn mesh_down_forgets_the_relay_observation() {
        let manager = bare_manager();
        {
            let mut state = lock(&manager.state);
            let attempt = state.reflexive.begin();
            state
                .reflexive
                .observed(attempt, 0, &Ok("198.51.100.21:41000".parse().unwrap()));
        }
        assert!(manager.take_reflexive_change());
        assert_eq!(
            lock(&manager.state).reflexive.address,
            Some("198.51.100.21:41000".parse().unwrap())
        );
        manager.mesh_down();
        assert_eq!(lock(&manager.state).reflexive.address, None);
        assert!(manager.take_reflexive_change());
        assert!(!manager.take_reflexive_change());
    }

    /// #1085: emptying the relay list while the mesh stays up forgets the relay's answer and
    /// tells the coordinator, since no relay is left to refresh it.
    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[tokio::test]
    async fn an_empty_relay_list_forgets_the_relay_observation() {
        let manager = bare_manager();
        {
            let mut state = lock(&manager.state);
            let attempt = state.reflexive.begin();
            state
                .reflexive
                .observed(attempt, 0, &Ok("198.51.100.21:41000".parse().unwrap()));
            assert!(state.reflexive.take_change());
            state.paths_generation = 7;
        }
        let credentials: CredentialSource = Arc::new(|| Err(io::ErrorKind::NotFound.into()));
        let start = PathsStart {
            relays: Vec::new(),
            generation: 7,
            identity: PathsIdentity::Leaf(credentials),
            reidentify: false,
        };
        run_paths(manager.owner.clone(), manager.state.clone(), start).await;
        assert_eq!(lock(&manager.state).reflexive.address, None);
        assert!(manager.take_reflexive_change());
    }

    /// #1085: a candidate reply that carries the relay's answer takes its change mark, so the
    /// coordinator is not told the same address again; an answer after the reply is news again.
    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[test]
    fn a_candidate_reply_takes_the_relay_change_mark() {
        let manager = bare_manager();
        let answer = |address: &str| {
            let mut state = lock(&manager.state);
            let attempt = state.reflexive.begin();
            state
                .reflexive
                .observed(attempt, 0, &Ok(address.parse().unwrap()));
        };
        answer("198.51.100.21:41000");
        assert_eq!(
            manager.take_relay_reflexive(),
            Some("198.51.100.21:41000".parse().unwrap())
        );
        assert!(!manager.take_reflexive_change(), "the reply was the news");
        answer("198.51.100.21:41007");
        assert!(manager.take_reflexive_change());
        assert_eq!(
            manager.take_relay_reflexive(),
            Some("198.51.100.21:41007".parse().unwrap()),
            "reading again still answers"
        );
    }

    /// Give `state` a pair that waits for a carrier, so the paths have a reason to start.
    #[cfg(all(target_os = "linux", feature = "mesh-dns", feature = "test-support"))]
    fn want_carrier(state: &Arc<Mutex<State>>, node: NodeId) {
        let mut state = lock(state);
        state.schedule.pairs.insert(node, pair(1, None));
        let mut request = Recovery::new(1, Reason::NoHandshake, false);
        assert!(request.attempt(Instant::now()));
        state.recovery.insert(node, request);
    }

    /// The own relay is published at once, with no host DNS refresh: it has no name to
    /// resolve, and waiting on the resolver held back the server node's only relay (#837).
    /// Driven through `set_list`, then the start `run_paths` gets.
    #[cfg(all(target_os = "linux", feature = "mesh-dns", feature = "test-support"))]
    #[tokio::test]
    async fn the_own_relay_starts_without_host_dns() {
        let _guard = crate::node_actions::relay_dns_test_guard();
        let manager = bare_manager();
        let outcome = manager.set_list(&serving(Vec::new()), None, || -> io::Result<bool> {
            panic!("the own relay must not wait for host DNS")
        });
        assert!(outcome.accepted);
        let entry = {
            let state = lock(&manager.state);
            let own = state
                .own_relay
                .as_ref()
                .expect("a serving node runs on its own relay");
            assert_eq!(state.relays, vec![own.entry.clone()]);
            assert_eq!(state.pending_relays, None);
            assert!(state.dns_status == DnsStatus::Clean);
            own.entry.clone()
        };
        manager.recheck_named_paths(|| -> DnsRefresh {
            panic!("a key change must not send the own relay to host DNS")
        });
        assert_eq!(lock(&manager.state).pending_relays, None);

        want_carrier(&manager.state, NodeId(3));
        let start = begin_paths(&manager.state).expect("a waiting pair starts the own relay");
        assert!(matches!(start.identity, PathsIdentity::OwnRelay(_)));
        assert_eq!(start.relays, vec![entry]);
    }

    /// Switching between the own relay and a listed relay never reuses the running pool,
    /// in either direction, even when the listed entry equals the own one so the relay list
    /// itself does not change (#837).
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn switching_to_or_from_the_own_relay_rebuilds_the_pool() {
        #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
        let _guard = crate::node_actions::relay_dns_test_guard();
        let manager = bare_manager();
        assert!(
            manager
                .set_list(&serving(Vec::new()), None, || Ok(true))
                .accepted
        );
        let own = lock(&manager.state).own_relay.clone().expect("own relay");
        let listed = serving(vec![own.entry.clone()]);
        let credentials: CredentialSource = Arc::new(|| Err(io::ErrorKind::NotConnected.into()));

        // Own to listed: the own pool runs; the same entry arrives listed.
        {
            let mut state = lock(&manager.state);
            state.paths = Some(Paths {
                running: super::test_paths::idle_paths(HostId([1; 16])),
                generation: state.paths_generation,
                own: true,
            });
        }
        let refreshed = std::cell::Cell::new(false);
        assert!(
            manager
                .set_list(&listed, None, || {
                    refreshed.set(true);
                    Ok(true)
                })
                .accepted
        );
        #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
        assert!(
            refreshed.get(),
            "a listed name needs host DNS even when the own relay had the same entry"
        );
        {
            let mut state = lock(&manager.state);
            assert!(state.own_relay.is_none());
            #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
            assert_eq!(state.pending_relays, None);
            assert_eq!(state.relays, vec![own.entry.clone()]);
            let start = state
                .begin_paths(PathsIdentity::Leaf(credentials.clone()))
                .expect("the switch queues a replacement of the own pool");
            assert!(!start.reidentify);
            assert!(
                state.rebuilds_pool(start.reidentify, false),
                "a leaf start must not reconcile the own pool"
            );
            state.paths_starting = None;
        }

        // Listed to own: a leaf pool runs; the listed entry goes away and the role stays.
        {
            let mut state = lock(&manager.state);
            state.paths = Some(Paths {
                running: super::test_paths::idle_paths(HostId([2; 16])),
                generation: state.paths_generation,
                own: false,
            });
        }
        assert!(
            manager
                .set_list(&serving(Vec::new()), None, || Ok(true))
                .accepted
        );
        {
            let state = lock(&manager.state);
            assert!(state.own_relay.is_some());
            assert_eq!(state.relays, vec![own.entry.clone()]);
        }
        // The switch started the own relay at once, and that start closes the leaf pool.
        let closed = async {
            while lock(&manager.state)
                .paths
                .as_ref()
                .is_some_and(|paths| !paths.own)
            {
                // The pool close has no signal to await; the 5 s timeout below bounds this poll.
                // sleep: 5 ms poll interval while waiting for the own start to close the pool.
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), closed)
            .await
            .expect("the own start closes the leaf pool");
    }

    /// Every switch between no relay, a listed relay and the own relay settles the same way
    /// whatever host DNS was doing when it came (#837): idle, still refreshing, or failed.
    /// The listed relay is the own relay's own entry, the edge where the list itself does
    /// not change. The own relay never waits for host DNS, even with a refresh in flight for
    /// its entry; a listed name always gets a refresh unless it is already resolved.
    #[cfg(all(target_os = "linux", feature = "mesh-dns", feature = "test-support"))]
    #[test]
    fn every_switch_between_no_relay_listed_and_own_settles() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Runs {
            Nothing,
            Listed,
            Own,
        }
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Dns {
            Idle,
            Refreshing,
            Failed,
        }
        const ALL: [Runs; 3] = [Runs::Nothing, Runs::Listed, Runs::Own];

        let _guard = crate::node_actions::relay_dns_test_guard();
        let entry = RelayEntry {
            name: "relay.example.org".into(),
            port: 0,
            addresses: Vec::new(),
            websocket: true,
        };
        let list = |runs: Runs| match runs {
            Runs::Nothing => RelayList::default(),
            Runs::Listed => serving(vec![entry.clone()]),
            Runs::Own => serving(Vec::new()),
        };
        // Apply `list` with host DNS ending in `dns`; a refreshing job waits on `held`.
        let apply = |manager: &Arc<RelayManager>,
                     list: &RelayList,
                     dns: Dns,
                     held: std::sync::mpsc::Receiver<()>| {
            let _ = match dns {
                Dns::Idle => manager.set_list(list, None, || Ok(true)),
                Dns::Failed => {
                    manager.set_list(list, None, || Err(io::ErrorKind::NotConnected.into()))
                }
                Dns::Refreshing => manager.set_list(list, None, move || {
                    DnsRefresh::Blocking(Box::new(move || {
                        let _ = held.recv();
                        Err(io::ErrorKind::NotConnected.into())
                    }))
                }),
            };
        };

        for from in ALL {
            for dns in [Dns::Idle, Dns::Refreshing, Dns::Failed] {
                for to in ALL {
                    let case = format!("{from:?} with host DNS {dns:?}, then {to:?}");
                    let manager = bare_manager();
                    let (release, held) = std::sync::mpsc::channel::<()>();
                    match from {
                        Runs::Listed => apply(&manager, &list(Runs::Listed), dns, held),
                        Runs::Nothing => {
                            let _ = manager.set_list(&list(Runs::Listed), None, || Ok(true));
                            apply(&manager, &list(Runs::Nothing), dns, held);
                        }
                        Runs::Own => {
                            apply(&manager, &list(Runs::Listed), dns, held);
                            let _ =
                                manager.set_list(&list(Runs::Own), None, || -> io::Result<bool> {
                                    panic!("{case}: the own relay must not wait for host DNS")
                                });
                        }
                    }

                    let refreshed = std::cell::Cell::new(false);
                    let _ = manager.set_list(&list(to), None, || {
                        refreshed.set(true);
                        Ok(true)
                    });
                    let state = lock(&manager.state);
                    assert_eq!(state.pending_relays, None, "{case}: nothing owed");
                    match to {
                        Runs::Own => {
                            assert!(!refreshed.get(), "{case}: own waited for host DNS");
                            assert!(state.own_relay.is_some(), "{case}");
                            assert_eq!(state.relays, vec![entry.clone()], "{case}");
                        }
                        Runs::Listed => {
                            assert_eq!(
                                refreshed.get(),
                                !(from == Runs::Listed && dns == Dns::Idle),
                                "{case}: a listed name gets host DNS unless already resolved"
                            );
                            assert!(state.own_relay.is_none(), "{case}");
                            assert_eq!(state.relays, vec![entry.clone()], "{case}");
                        }
                        Runs::Nothing => {
                            assert!(state.own_relay.is_none(), "{case}");
                            assert!(state.relays.is_empty(), "{case}");
                        }
                    }
                    drop(state);
                    drop(release);
                }
            }
        }
    }

    /// Off Linux, leaving the own relay for a list that names the same entry still refreshes
    /// host DNS, though the list itself did not change (#837).
    #[cfg(all(
        not(target_os = "linux"),
        feature = "mesh-dns",
        feature = "test-support"
    ))]
    #[test]
    fn leaving_the_own_relay_for_its_listed_entry_refreshes_host_dns() {
        #[cfg(target_os = "macos")]
        let _guard = crate::node_actions::relay_dns_test_guard();
        let manager = bare_manager();
        let outcome = manager.set_list(&serving(Vec::new()), None, || -> io::Result<bool> {
            panic!("the own relay must not wait for host DNS")
        });
        assert!(outcome.accepted);
        let entry = lock(&manager.state)
            .own_relay
            .as_ref()
            .expect("a serving node runs on its own relay")
            .entry
            .clone();
        // The first refresh fails: the next install of the same list must refresh again.
        let outcome = manager.set_list(&serving(vec![entry.clone()]), None, || {
            Err(io::ErrorKind::NotConnected.into())
        });
        assert!(!outcome.accepted);
        let refreshed = std::cell::Cell::new(false);
        let outcome = manager.set_list(&serving(vec![entry.clone()]), None, || {
            refreshed.set(true);
            Ok(true)
        });
        assert!(outcome.accepted);
        assert!(
            refreshed.get(),
            "a failed refresh is retried for the listed name"
        );
        {
            let state = lock(&manager.state);
            assert!(state.own_relay.is_none());
            assert_eq!(state.relays, vec![entry.clone()]);
        }
        // Settled: the same list again owes nothing.
        let outcome = manager.set_list(&serving(vec![entry]), None, || -> io::Result<bool> {
            panic!("a settled list is not refreshed again")
        });
        assert!(outcome.accepted);
    }

    /// Replacing paths keeps one deadline task for waiting pairs and rejudges failures only.
    #[test]
    fn replacement_paths_do_not_duplicate_waiting_pair_deadlines() {
        let waiting = NodeId(1);
        let failed = NodeId(2);
        let mut state = State::default();
        state.schedule.pairs.insert(waiting, pair(11, None));
        state
            .schedule
            .pairs
            .insert(failed, pair(12, Some(Reason::NoHandshake)));

        assert_eq!(
            take_rejudges(&mut state),
            vec![(failed, 12, Reason::NoHandshake)]
        );
        assert_eq!(state.schedule.pairs[&waiting].relayed, None);
        assert_eq!(state.schedule.pairs[&failed].relayed, None);
    }

    /// Replacing the list during the first lookup retires it and preserves its demand.
    #[test]
    fn replacing_the_first_relay_start_queues_the_latest_list() {
        let state = Arc::new(Mutex::new(State::default()));
        let node = NodeId(1);
        let credentials: CredentialSource = Arc::new(|| Err(io::ErrorKind::NotConnected.into()));
        let old = {
            let mut state = lock(&state);
            state.relays.push(RelayEntry {
                name: "old-relay.internal".to_owned(),
                port: 443,
                addresses: Vec::new(),
                websocket: false,
            });
            state.schedule.pairs.insert(node, pair(1, None));
            state
                .recovery
                .insert(node, Recovery::new(1, Reason::NoHandshake, false));
            state
                .begin_paths(PathsIdentity::Leaf(credentials.clone()))
                .expect("first start")
        };
        let retiring = Starting {
            state: state.clone(),
            generation: old.generation,
        };
        let current = {
            let mut state = lock(&state);
            state.relays[0].name = "new-relay.internal".to_owned();
            state.request_replacement();
            state.schedule.pairs.clear();
            state.recovery.clear();
            assert!(!state.matches_start(old.generation, &old.relays));
            state
                .begin_paths(PathsIdentity::Leaf(credentials))
                .expect("replacement start")
        };
        drop(retiring);
        let state = lock(&state);
        assert_eq!(current.relays[0].name, "new-relay.internal");
        assert_eq!(state.paths_starting, Some(current.generation));
        assert!(state.matches_start(current.generation, &current.relays));
    }

    /// The relay reason reads as the end of "because ...".
    #[test]
    fn the_reason_reads_as_a_sentence() {
        assert_eq!(
            Reason::NoHandshake.sentence(),
            "no direct handshake within 5 seconds"
        );
    }

    /// A DNS refresh failure must still leave the listed UDP address available for dialing.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn listed_udp_relay_survives_failed_dns_refresh() {
        let _guard = crate::node_actions::relay_dns_test_guard();
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let list = RelayList {
            relays: vec![
                RelayEntry {
                    name: "numeric-relay.example.org".to_owned(),
                    port: 443,
                    addresses: vec![Ipv4Addr::LOCALHOST.into()],
                    websocket: true,
                },
                RelayEntry {
                    name: "named-relay.example.org".to_owned(),
                    port: 443,
                    addresses: Vec::new(),
                    websocket: true,
                },
            ],
            serve: None,
        };
        let manager = RelayManager::new(owner.clone(), &list);
        let start = std::time::Instant::now();
        assert!(manager.activate_pending(|| Err(io::ErrorKind::NotConnected.into())));
        eprintln!(
            "saved UDP relay admission with DNS unavailable: {:?}",
            start.elapsed()
        );
        {
            let state = lock(&manager.state);
            assert_eq!(state.relays.len(), 1);
            assert_eq!(state.relays[0].listed_ipv4(), list.relays[0].listed_ipv4());
            assert_eq!(state.relays[0].name, list.relays[0].name);
            assert!(!state.relays[0].websocket);
            assert_eq!(state.pending_relays.as_ref(), Some(&list.relays));
        }
        assert!(manager.activate_pending(|| Ok(true)));
        let state = lock(&manager.state);
        assert_eq!(state.relays, list.relays);
        assert_eq!(state.pending_relays, None);
        drop(state);

        let pushed = RelayManager::new(owner, &RelayList::default());
        assert!(pushed.set_list(&list, None, || Ok(false)).accepted);
        assert!(pushed.has_relays());
        assert!(
            pushed
                .set_list(&RelayList::default(), None, || Ok(true))
                .accepted
        );

        let listed = RelayList {
            relays: numeric_udp_relays(&list.relays),
            serve: None,
        };
        assert!(
            manager
                .set_list(&listed, None, || Err(io::ErrorKind::NotConnected.into()))
                .accepted
        );
        let refreshed = std::cell::Cell::new(false);
        assert!(manager.activate_pending(|| {
            refreshed.set(true);
            Ok(true)
        }));
        assert!(
            refreshed.get(),
            "retiring named paths still needs a refresh"
        );
        assert!(
            pushed
                .set_list(&listed, None, || -> io::Result<bool> {
                    panic!("listed UDP must skip DNS refresh")
                })
                .accepted
        );
    }

    /// DNS cleanup cannot retain a list that the coordinator withdrew.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1804_withdrawal_precedes_dns_cleanup() {
        let _guard = crate::node_actions::relay_dns_test_guard();
        let (manager, list) = dns_review_fixture();
        assert!(manager.set_list(&list, None, || Ok(true)).accepted);
        let _ = manager.set_list(&RelayList::default(), None, || {
            assert!(!manager.has_relays(), "withdrawal must precede DNS cleanup");
            Err(io::ErrorKind::NotConnected.into())
        });
        assert!(!manager.has_relays());
        assert!(manager.activate_pending(|| Ok(true)));
        assert!(
            !manager.has_relays(),
            "DNS retry must not restore the withdrawn list"
        );
    }

    /// Listed UDP is ready even while DNS is still working on the mixed list.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1804_mixed_list_admits_udp_before_dns_refresh() {
        let _guard = crate::node_actions::relay_dns_test_guard();
        let (manager, list) = dns_review_fixture();
        assert!(
            manager
                .set_list(&list, None, || {
                    assert_eq!(
                        lock(&manager.state).relays,
                        numeric_udp_relays(&list.relays)
                    );
                    Ok(true)
                })
                .accepted
        );
        assert_eq!(lock(&manager.state).relays, list.relays);
        let _ = manager.set_list(&RelayList::default(), None, || Ok(true));
    }

    /// A stalled worker cannot delay numeric admission or revive a later withdrawal.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1804_stalled_dns_uses_only_current_intent() {
        let _guard = crate::node_actions::relay_dns_test_guard();
        let (manager, list) = dns_review_fixture();
        let (entered, running) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (cleaned, done) = std::sync::mpsc::channel();
        {
            let _owner = manager
                .owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                manager
                    .set_list(&list, None, || DnsRefresh::Blocking(Box::new(move || {
                        entered.send(()).expect("signal entered");
                        blocked.recv().expect("release old refresh");
                        Ok(true)
                    })))
                    .accepted
            );
            running
                .recv_timeout(Duration::from_secs(5))
                .expect("resolver worker starts without the owner lock");
            assert_eq!(
                lock(&manager.state).relays,
                numeric_udp_relays(&list.relays)
            );
        }
        assert!(
            manager
                .set_list(&RelayList::default(), None, || DnsRefresh::Blocking(
                    Box::new(move || {
                        cleaned.send(()).expect("signal cleanup");
                        Ok(true)
                    })
                ))
                .accepted
        );
        assert!(!manager.has_relays());
        release.send(()).expect("let old DNS complete");
        done.recv_timeout(Duration::from_secs(5))
            .expect("cleanup runs after the old request");
        assert!(
            !manager.has_relays(),
            "an older DNS result cannot revive a withdrawn path"
        );
    }

    /// A same-list activation during DNS refresh schedules one current-epoch retry.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn j1816_same_list_activation_retries_after_blocked_refresh() {
        let _guard = crate::node_actions::relay_dns_test_guard();
        let (manager, list) = dns_review_fixture();
        let (first_started, first_running) = std::sync::mpsc::channel();
        let (release_first, first_waiting) = std::sync::mpsc::channel::<()>();
        let (retry_started, retry_running) = std::sync::mpsc::channel();
        let retry_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_retry = retry_count.clone();

        assert!(
            manager
                .set_list(&list, None, || DnsRefresh::Blocking(Box::new(move || {
                    first_started.send(()).expect("signal first refresh");
                    first_waiting.recv().expect("release first refresh");
                    Ok(false)
                })))
                .accepted
        );
        first_running
            .recv_timeout(Duration::from_secs(5))
            .expect("first DNS refresh starts");

        assert!(manager.activate_pending(|| {
            DnsRefresh::Blocking(Box::new(move || {
                count_retry.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                retry_started.send(()).expect("signal DNS retry");
                Ok(true)
            }))
        }));
        release_first.send(()).expect("finish stale DNS snapshot");

        let retry_result = retry_running.recv_timeout(Duration::from_secs(5));
        assert_eq!(
            retry_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "expected 1 retry, got {}",
            retry_count.load(std::sync::atomic::Ordering::SeqCst)
        );
        retry_result.expect("current DNS retry starts after the stale snapshot");
    }

    /// A mixed list with one protected name and one authenticated listed UDP address.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    fn dns_review_fixture() -> (Arc<RelayManager>, RelayList) {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let list = RelayList {
            relays: vec![
                RelayEntry {
                    name: "listed.example.org".into(),
                    port: 443,
                    addresses: vec![Ipv4Addr::LOCALHOST.into()],
                    websocket: true,
                },
                RelayEntry {
                    name: "named.example.org".into(),
                    port: 443,
                    addresses: Vec::new(),
                    websocket: false,
                },
            ],
            serve: None,
        };
        (RelayManager::new(owner, &RelayList::default()), list)
    }

    /// A stale DNS result that finishes after a same-list retry cannot undo it. The retry
    /// bumps the DNS epoch, so the older failure is ignored: the status stays Clean and the
    /// full list stays published (#705 J1839 N1). Without the bump this test fails.
    #[cfg(all(target_os = "linux", feature = "mesh-dns"))]
    #[test]
    fn stale_dns_failure_after_same_list_retry_keeps_the_list_clean() {
        let _guard = crate::node_actions::relay_dns_test_guard();
        let (manager, list) = dns_review_fixture();
        let (started, running) = std::sync::mpsc::channel();
        let (release, waiting) = std::sync::mpsc::channel::<()>();
        assert!(
            manager
                .set_list(&list, None, || DnsRefresh::Blocking(Box::new(move || {
                    started.send(()).expect("signal stale refresh");
                    waiting.recv().expect("release stale refresh");
                    Err(io::ErrorKind::NotConnected.into())
                })))
                .accepted
        );
        running
            .recv_timeout(Duration::from_secs(5))
            .expect("the first DNS refresh starts");
        assert!(manager.activate_pending(|| Ok(true)));
        {
            let state = lock(&manager.state);
            assert!(state.dns_status == DnsStatus::Clean);
            assert_eq!(state.relays, list.relays);
        }
        release.send(()).expect("finish the stale DNS snapshot");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while matches!(lock(&manager.state).dns_queue, DnsQueue::Running(_)) {
            assert!(
                std::time::Instant::now() < deadline,
                "the DNS worker must finish the stale job"
            );
            // sleep: poll the blocking worker, which has no completion signal of its own.
            std::thread::sleep(Duration::from_millis(5));
        }
        let state = lock(&manager.state);
        assert!(
            state.dns_status == DnsStatus::Clean,
            "a stale failure must not defer the current list"
        );
        assert_eq!(state.relays, list.relays);
        assert_eq!(state.pending_relays, None);
    }

    /// A node connects to at most one home relay and three standbys even if more are listed (D402 Q9).
    #[tokio::test]
    async fn resolve_bounds_connected_relays_to_home_plus_three_standbys() {
        let relays: Vec<RelayEntry> = (1_u8..=6)
            .map(|index| RelayEntry {
                name: format!("relay-{index}.example.org"),
                addresses: vec![std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, index))],
                port: 443,
                websocket: false,
            })
            .collect();
        let specs = resolve(&relays).await;
        assert_eq!(specs.len(), relay_path::MAX_CONNECTED_RELAYS);
        assert_eq!(specs[0].name, "relay-1.example.org");
        assert_eq!(specs[3].name, "relay-4.example.org");
    }

    /// The coordinator's serve parameters cannot override the host's signed role.
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn a_relay_serve_request_needs_the_signed_host_role() {
        use infraternal_plugin_relay::testing::{Authority, Purpose};
        const NAME: &str = "relay.example.org";
        let mut ca = Authority::new();
        let (leaf, key) = ca.issue_pem(Purpose::Relay(NAME));
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        manager.require_role(Arc::new(|| false));
        let list = RelayList {
            relays: Vec::new(),
            serve: Some(crate::relay_list::ServeRelay {
                websocket: false,
                name: NAME.into(),
                port: 0,
                leaf: format!("{leaf}{key}"),
                roots: vec![ca.pem()],
                revoked: Vec::new(),
            }),
        };
        let outcome = manager.set_role(&list, None);
        assert!(!outcome.accepted);
        assert!(lock(&manager.state).role.is_none());
    }

    /// A relay role whose UDP port is taken says why in its outcome, so the coordinator can
    /// put the cause in the server's journal (#580).
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn a_taken_relay_port_reports_why() {
        use infraternal_plugin_relay::testing::{Authority, Purpose};

        const NAME: &str = "relay.example.org";
        let mut ca = Authority::new();
        let (leaf, key) = ca.issue_pem(Purpose::Relay(NAME));
        // Hold the port the role will ask for, on the address it binds.
        let holder = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let taken = holder.local_addr().unwrap().port();
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        let list = RelayList {
            relays: Vec::new(),
            serve: Some(crate::relay_list::ServeRelay {
                websocket: false,
                name: NAME.into(),
                port: taken,
                leaf: format!("{leaf}{key}"),
                roots: vec![ca.pem()],
                revoked: Vec::new(),
            }),
        };
        let outcome = manager.set_role(&list, None);
        assert_eq!(outcome.serving, None);
        assert_eq!(
            outcome.bind_refused,
            Some(crate::relay_list::BindRefused::InUse)
        );
        assert!(lock(&manager.state).role.is_none());
    }

    /// A relay role for `port` with a fresh relay leaf, and a manager whose socket source is
    /// `source` (#892): the pieces of the socket-unit tests below.
    #[cfg(feature = "test-support")]
    fn relay_role_fixture(port: u16, source: SocketSource) -> (Arc<RelayManager>, RelayList) {
        use infraternal_plugin_relay::testing::{Authority, Purpose};

        const NAME: &str = "relay.example.org";
        let mut ca = Authority::new();
        let (leaf, key) = ca.issue_pem(Purpose::Relay(NAME));
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        *lock(&manager.socket) = source;
        let list = RelayList {
            relays: Vec::new(),
            serve: Some(crate::relay_list::ServeRelay {
                websocket: false,
                name: NAME.into(),
                port,
                leaf: format!("{leaf}{key}"),
                roots: vec![ca.pem()],
                revoked: Vec::new(),
            }),
        };
        (manager, list)
    }

    /// Without the socket it was handed, a socket-activated node, or one without root on a low
    /// port, leaves the relay off and says it needs its socket unit; it never binds the port
    /// itself (#892 plan r10).
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn relay_role_no_socket_stays_off_when_it_must_not_bind() {
        // A free high port, so a wrong bind would succeed and fail the test.
        let free = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let activated = SocketSource {
            handed: None,
            root: false,
            activated: true,
        };
        let (manager, list) = relay_role_fixture(free, activated);
        let outcome = manager.set_role(&list, None);
        assert_eq!(outcome.serving, None);
        assert_eq!(
            outcome.bind_refused,
            Some(crate::relay_list::BindRefused::NeedsSocketUnit)
        );
        assert!(lock(&manager.state).role.is_none());
        assert!(
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, free)).is_ok(),
            "the node did not bind the port"
        );

        let low_without_root = SocketSource {
            handed: None,
            root: false,
            activated: false,
        };
        let (manager, list) = relay_role_fixture(443, low_without_root);
        let outcome = manager.set_role(&list, None);
        assert_eq!(
            outcome.bind_refused,
            Some(crate::relay_list::BindRefused::NeedsSocketUnit)
        );
        assert!(lock(&manager.state).role.is_none());
    }

    /// A node that was handed the relay's socket serves on it, reports its port, and keeps
    /// serving on it after a role rebuild; the master copy stays open throughout (#892 r8).
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn relay_role_adopt_handed_socket_serves_on_it() {
        let handed: &'static std::net::UdpSocket = Box::leak(Box::new(
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap(),
        ));
        let port = handed.local_addr().unwrap().port();
        let source = SocketSource {
            handed: Some(handed),
            root: false,
            activated: true,
        };
        let (manager, mut list) = relay_role_fixture(port, source);
        let outcome = manager.set_role(&list, None);
        assert_eq!(outcome.serving, Some(port));
        assert_eq!(outcome.bind_refused, None);

        // A new name rebuilds the role on a fresh clone of the same socket.
        list.serve.as_mut().unwrap().name = "relay-2.example.org".into();
        let outcome = manager.set_role(&list, None);
        assert_eq!(outcome.serving, Some(port));
        assert_eq!(handed.local_addr().unwrap().port(), port);

        // No role: the relay stops, the handed socket stays open for the next one.
        list.serve = None;
        manager.set_role(&list, None);
        assert!(lock(&manager.state).role.is_none());
        assert_eq!(handed.local_addr().unwrap().port(), port);
    }

    /// A handed socket on another port than the list asks for leaves the relay off with the
    /// reinstall hint; the node never binds the asked-for port instead (#892 r8).
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn relay_role_adopt_refuses_a_socket_for_another_port() {
        let handed: &'static std::net::UdpSocket = Box::leak(Box::new(
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap(),
        ));
        let bound = handed.local_addr().unwrap().port();
        let other = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert_ne!(bound, other);
        let source = SocketSource {
            handed: Some(handed),
            root: true,
            activated: false,
        };
        let (manager, list) = relay_role_fixture(other, source);
        let outcome = manager.set_role(&list, None);
        assert_eq!(outcome.serving, None);
        assert_eq!(
            outcome.bind_refused,
            Some(crate::relay_list::BindRefused::SocketUnitMismatch)
        );
        assert!(
            crate::relay_list::BindRefused::SocketUnitMismatch
                .fix()
                .contains("server init --system")
        );
        assert!(
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, other)).is_ok(),
            "the node did not bind the asked-for port"
        );
    }

    /// Updating only the CA roots changes which host leaves the live relay accepts.
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn a_relay_role_reloads_changed_ca_roots() {
        use infraternal_plugin_relay::{
            client::Client,
            testing::{Authority, Purpose},
            tls,
            wire::HostId,
        };

        const NAME: &str = "relay.example.org";
        let mut first_ca = Authority::new();
        let (leaf, key) = first_ca.issue_pem(Purpose::Relay(NAME));
        let first_root = first_ca.pem();
        let mut second_ca = Authority::new();
        let second_root = second_ca.pem();
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        let mut list = RelayList {
            relays: Vec::new(),
            serve: Some(crate::relay_list::ServeRelay {
                websocket: false,
                name: NAME.into(),
                port: 0,
                leaf: format!("{leaf}{key}"),
                roots: vec![first_root.clone()],
                revoked: Vec::new(),
            }),
        };
        manager.set_role(&list, None);
        list.serve.as_mut().unwrap().roots.push(second_root);
        manager.set_role(&list, None);
        let port = lock(&manager.state)
            .role
            .as_ref()
            .expect("the relay role remains running")
            .relay
            .local_addr()
            .unwrap()
            .port();
        // The role binds all IPv4 interfaces; this isolated client dials the same port on loopback.
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        let mut host = second_ca.issue(Purpose::Host(HostId([2; 16])));
        host.roots = first_ca.issue(Purpose::Host(HostId([3; 16]))).roots;
        let config = tls::client_config(host).unwrap();
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let (client, _notices) =
            Client::connect(&endpoint, config, address, NAME, Duration::from_secs(5))
                .await
                .expect("the relay accepts a leaf from the newly trusted CA");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let hosts = lock(&manager.state)
                    .role
                    .as_ref()
                    .expect("the relay role remains running")
                    .relay
                    .stats()
                    .hosts;
                if hosts == 1 {
                    break;
                }
                // sleep: let the relay accept task publish registration without busy-spinning.
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the refreshed host registers with the relay");
        client
            .connection()
            .close(quinn::VarInt::from_u32(0), b"test finished");
    }
}

/// #1085: the relay's view of this node's public address, as the candidate reply reports it.
#[cfg(all(test, target_os = "linux"))]
mod relay_reflexive_tests {
    #![allow(clippy::unwrap_used)]
    use super::RelayReflexive;
    use std::io;
    use std::net::SocketAddr;

    /// Start an observation through `relay` and give it `result` at once.
    fn answer(reflexive: &mut RelayReflexive, relay: usize, result: &io::Result<SocketAddr>) {
        let attempt = reflexive.begin();
        reflexive.observed(attempt, relay, result);
    }

    /// A timed-out probe, the failure that clears an answer.
    fn timed_out() -> io::Result<SocketAddr> {
        Err(io::ErrorKind::TimedOut.into())
    }

    /// A new answer is reported once, the same answer again is not news, and a failed answer
    /// clears the address (a stale mapping must not be published) and is news too. A carrier that
    /// cannot probe, or a slot gone meanwhile, leaves the answer alone.
    #[test]
    fn each_change_is_reported_once_and_a_failure_clears_the_address() {
        let mut reflexive = RelayReflexive::default();
        assert!(!reflexive.take_change(), "nothing seen yet");
        let first = "198.51.100.21:41000".parse().unwrap();
        answer(&mut reflexive, 0, &Ok(first));
        assert_eq!(reflexive.address, Some(first));
        assert!(reflexive.take_change());
        assert!(!reflexive.take_change(), "a change is reported once");
        answer(&mut reflexive, 0, &Ok(first));
        assert!(!reflexive.take_change(), "the same answer is not news");
        let moved = "198.51.100.21:41007".parse().unwrap();
        answer(&mut reflexive, 0, &Ok(moved));
        assert_eq!(reflexive.address, Some(moved));
        assert!(reflexive.take_change());
        answer(&mut reflexive, 0, &timed_out());
        assert_eq!(reflexive.address, None);
        assert!(reflexive.take_change());
        answer(&mut reflexive, 0, &timed_out());
        assert!(!reflexive.take_change(), "a second failure is not news");
        answer(&mut reflexive, 0, &Ok(first));
        assert!(reflexive.take_change());
        for silent in [io::ErrorKind::Unsupported, io::ErrorKind::NotConnected] {
            answer(&mut reflexive, 0, &Err(silent.into()));
            assert_eq!(
                reflexive.address,
                Some(first),
                "{silent:?} says nothing about the mapping"
            );
            assert!(!reflexive.take_change());
        }
    }

    /// Observations that finish out of order: a slow failure started before a fresh answer, or
    /// a failure through another relay, leaves the answer; a newer failure through the relay
    /// that produced it clears it, and a slow answer started before that is dropped.
    #[test]
    fn an_older_or_unrelated_failure_never_clears_a_fresh_answer() {
        let mut reflexive = RelayReflexive::default();
        let fresh = "198.51.100.21:41007".parse().unwrap();
        let slow = reflexive.begin();
        answer(&mut reflexive, 0, &Ok(fresh));
        reflexive.observed(slow, 0, &timed_out());
        assert_eq!(reflexive.address, Some(fresh), "the relay flapped");
        answer(&mut reflexive, 1, &timed_out());
        assert_eq!(reflexive.address, Some(fresh), "a backup relay failed");
        assert!(reflexive.take_change());
        assert!(!reflexive.take_change());
        let late = reflexive.begin();
        answer(&mut reflexive, 0, &timed_out());
        assert_eq!(reflexive.address, None, "its own relay failed later");
        reflexive.observed(late, 1, &Ok("198.51.100.21:41000".parse().unwrap()));
        assert_eq!(reflexive.address, None, "an answer older than the failure");
        answer(&mut reflexive, 1, &Ok(fresh));
        assert_eq!(reflexive.address, Some(fresh));
        answer(&mut reflexive, 0, &timed_out());
        assert_eq!(reflexive.address, Some(fresh), "relay 1 produced it now");
    }
}

/// Tests that drive the whole node plugin with a relay manager attached: `mesh.down` clearing
/// relay pairs, and relay observations raising `mesh.changed` through `take_events`. They start
/// no `WireGuard` device or relay socket.
#[cfg(test)]
mod mesh_down_review_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;

    /// #1085: a relay observation alone raises `mesh.changed`, once; when another change is
    /// pending too, one event takes both marks, so the observation does not raise a second one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_relay_observation_raises_mesh_changed_once() {
        use infraternal_plugin_api::AgentPlugin;

        let changed = || vec![("mesh.changed", b"{}".to_vec())];
        let mut plugin =
            crate::node_actions::MeshNodePlugin::from_node(crate::node::Node::default());
        plugin.relays = Some(RelayManager::new(
            plugin.owner.clone(),
            &RelayList::default(),
        ));
        let observe = |plugin: &crate::node_actions::MeshNodePlugin, address: &str| {
            let manager = plugin.relays.as_ref().expect("relay manager");
            let mut state = lock(&manager.state);
            let attempt = state.reflexive.begin();
            state
                .reflexive
                .observed(attempt, 0, &Ok(address.parse().expect("address fixture")));
        };
        assert!(plugin.take_events().is_empty(), "nothing happened yet");
        observe(&plugin, "198.51.100.21:41000");
        assert_eq!(plugin.take_events(), changed());
        assert!(plugin.take_events().is_empty(), "reported once");
        observe(&plugin, "198.51.100.21:41007");
        plugin
            .changed
            .store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(plugin.take_events(), changed());
        assert!(
            plugin.take_events().is_empty(),
            "the relay mark was taken with the other one"
        );
    }

    /// The `mesh.down` action clears relay pairs along with the node's mesh interface.
    #[test]
    fn mesh_down_action_clears_pair_state() {
        use infraternal_plugin_api::AgentPlugin;

        let mut plugin =
            crate::node_actions::MeshNodePlugin::from_node(crate::node::Node::default());
        plugin.relays = Some(RelayManager::new(
            plugin.owner.clone(),
            &RelayList::default(),
        ));
        {
            let manager = plugin.relays.as_ref().expect("relay manager");
            let mut state = lock(&manager.state);
            state.schedule.pairs.insert(
                NodeId(1),
                Pair {
                    peer: Peer {
                        key: crate::policy::model::PublicKey([1; 32]),
                        previous_key: None,
                        previous_active: false,
                        addresses: crate::policy::model::Addresses {
                            ipv4: "10.254.0.2".parse().expect("IPv4 fixture"),
                            ipv6: "fd01::2".parse().expect("IPv6 fixture"),
                        },
                        endpoint: None,
                        candidates: Vec::new(),
                        ipv4_only: false,
                        side_port: false,
                    },
                    installed: SystemTime::now(),
                    install_grace_elapsed: false,
                    relayed: Some(Reason::NoHandshake),
                    generation: 3,
                },
            );
            state
                .recovery
                .insert(NodeId(1), Recovery::new(3, Reason::NoHandshake, false));
            state.starting = true;
        }

        plugin.call("mesh.down", b"{}").expect("mesh down action");

        let manager = plugin.relays.as_ref().expect("relay manager");
        let state = lock(&manager.state);
        assert!(state.schedule.pairs.is_empty());
        assert!(state.recovery.is_empty());
        assert!(!state.starting);
    }

    /// Mesh down invalidates a path start that is still using the previous mesh identity.
    #[test]
    fn mesh_down_invalidates_an_inflight_start() {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        {
            let mut state = lock(&manager.state);
            state.paths_starting = Some(2);
            state.paths_generation = 2;
            state.starting = true;
        }

        manager.mesh_down();

        let state = lock(&manager.state);
        assert_eq!(state.paths_starting, None);
        assert!(!state.starting);
        assert_eq!(state.paths_generation, 3);
    }

    /// A key commit invalidates startup work that captured the predecessor mesh identity.
    #[test]
    fn identity_change_invalidates_an_inflight_start() {
        let owner = Arc::new(SharedOwner::new(Owner {
            node: None,
            path: None,
            restore_failed: false,
            peer_gate: None,
            applying: None,
        }));
        let manager = RelayManager::new(owner, &RelayList::default());
        {
            let mut state = lock(&manager.state);
            state.paths_starting = Some(4);
            state.paths_generation = 4;
        }

        manager.identity_changed();

        let state = lock(&manager.state);
        assert_eq!(state.paths_starting, None);
        assert_eq!(state.paths_generation, 5);
    }
}

/// Relay path fixtures shared by the test modules of this file.
#[cfg(all(test, feature = "test-support"))]
mod test_paths {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::relay_path::PairSecret;
    use infraternal_plugin_relay::testing::{Authority, Purpose};
    use tokio::sync::mpsc;

    /// Start idle relay paths; the empty relay list sends no network traffic.
    pub(super) fn idle_paths(host: HostId) -> Arc<RelayPaths> {
        let mut authority = Authority::new();
        let credentials = authority.issue(Purpose::Host(host));
        let (events, _receiver) = mpsc::channel(16);
        Arc::new(
            RelayPaths::start(
                PairSecret::from_private(&[1; 32]).unwrap(),
                9,
                Vec::new(),
                credentials,
                events,
            )
            .unwrap(),
        )
    }
}

/// A removed pair cannot keep the loopback shim after an async relay judgement completes.
#[cfg(all(test, feature = "test-support"))]
mod stale_relay_path_review_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::test_paths::idle_paths;
    use super::*;
    use crate::{dataplane::Peer, relay_path::PairSecret};

    /// A data-plane adapter whose callbacks succeed without touching a `WireGuard` device.
    struct TestUpdater;

    impl EndpointUpdater for TestUpdater {
        fn handshake_preparer(
            &self,
            _peer: &Peer,
        ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
            Ok(Arc::new(|| Ok(())))
        }

        fn handshake_starter(&self, _peer: &Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
            Ok(Arc::new(|| {}))
        }

        fn route_mtu_updater(&self, _peer: &Peer) -> RouteMtuUpdater {
            Arc::new(|_| Ok(()))
        }
    }

    /// Make a relayable peer without opening a `WireGuard` device.
    fn test_peer(key: u8) -> Peer {
        Peer {
            key: PairSecret::from_private(&[key; 32]).unwrap().public(),
            previous_key: None,
            previous_active: false,
            addresses: crate::policy::model::Addresses {
                ipv4: "10.254.0.2".parse().unwrap(),
                ipv6: "fd01::2".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        }
    }

    /// A pair removed during its relay await releases its now-stale shim and task.
    #[tokio::test]
    async fn stale_relay_judgement_releases_its_shim() {
        let node = NodeId(5);
        let host = label(node);
        let paths = idle_paths(host);
        let mut updater = TestUpdater;
        let local = paths
            .relay_with_endpoint(&mut updater, host, &test_peer(3))
            .await
            .unwrap();
        let state = Arc::new(Mutex::new(State::default()));

        record_registration(&paths, &state, node, 9, None, local).await;
        assert!(!paths.has_registered_peer_for_test(host));
        paths.shutdown(false).await;
    }

    /// An expired race can remove its late registration while another peer keeps this pool.
    #[tokio::test]
    async fn parked_race_releases_its_late_registration_only() {
        let node = NodeId(5);
        let host = label(node);
        let other = label(NodeId(6));
        let paths = idle_paths(host);
        let mut updater = TestUpdater;
        paths
            .relay_with_endpoint(&mut updater, other, &test_peer(4))
            .await
            .unwrap();
        let local = paths
            .relay_with_endpoint(&mut updater, host, &test_peer(3))
            .await
            .unwrap();
        let started = SystemTime::now();
        let mut request = Recovery::new(9, Reason::RecoveryRace, true);
        request.race_started = Some(started);
        let _ = request.park_race();
        let state = Mutex::new(State {
            paths: Some(Paths {
                running: paths.clone(),
                generation: 1,
                own: false,
            }),
            recovery: BTreeMap::from([(node, request)]),
            ..State::default()
        });
        record_registration(&paths, &state, node, 9, Some(started), local).await;
        assert!(!paths.has_registered_peer_for_test(host));
        assert!(paths.has_registered_peer_for_test(other));
        paths.shutdown(false).await;
    }

    /// The next pool turn waits for teardown and sees the old shims gone.
    #[tokio::test]
    async fn a_new_pool_cannot_start_during_retirement() {
        let host = label(NodeId(5));
        let paths = idle_paths(host);
        let mut updater = TestUpdater;
        paths
            .relay_with_endpoint(&mut updater, host, &test_peer(3))
            .await
            .unwrap();
        let state = Mutex::new(State::default());
        let original = pool_turn(&state).await;
        lock(&state).retiring_paths = Some(paths.clone());

        let next = pool_turn(&state);
        tokio::pin!(next);
        tokio::select! {
            biased;
            _ = &mut next => panic!("pool creation overlapped retirement"),
            () = std::future::ready(()) => {}
        }
        assert!(paths.has_registered_peer_for_test(host));
        drop(original);
        let _next = next.await;
        assert!(!paths.has_registered_peer_for_test(host));
    }

    /// Unresolvable or IPv6-only entries in the first four slots do not starve later IPv4 relays.
    #[tokio::test]
    async fn resolve_skips_unresolvable_entries_before_applying_bound() {
        let entries = vec![
            RelayEntry {
                name: "v6-only-a.invalid".into(),
                addresses: vec!["2001:db8::1".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "v6-only-b.invalid".into(),
                addresses: vec!["2001:db8::2".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-1.internal".into(),
                addresses: vec!["198.51.100.1".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-2.internal".into(),
                addresses: vec!["198.51.100.2".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-3.internal".into(),
                addresses: vec!["198.51.100.3".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-4.internal".into(),
                addresses: vec!["198.51.100.4".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
            RelayEntry {
                name: "relay-5.internal".into(),
                addresses: vec!["198.51.100.5".parse().unwrap()],
                port: 3478,
                websocket: false,
            },
        ];
        let resolved = resolve(&entries).await;
        let names: Vec<_> = resolved.iter().map(|spec| spec.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "relay-1.internal",
                "relay-2.internal",
                "relay-3.internal",
                "relay-4.internal",
            ]
        );
    }

    /// Production constructors (`MeshNodePlugin::from_node_at` ->
    /// `run_paths`) subscribe `RelayPaths` to Slice B's `NetworkChanges` bus so `Wake` clears
    /// direct-address back-offs while `Sleep` leaves them alone (#580, P1-1).
    #[cfg(all(target_os = "linux", feature = "test-support"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_relay_manager_wires_network_changes_bus() {
        use infraternal_plugin_api::network_change::{NetworkChangeKind, NetworkChanges};
        use infraternal_plugin_relay::{
            relay::{Limits, Relay},
            testing::{Authority, Purpose},
        };
        use std::net::IpAddr;
        use std::os::unix::fs::DirBuilderExt as _;

        let dir = std::env::temp_dir().join(format!(
            "infraternal-p1-1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let (store, _) = crate::node_state::Store::open(&dir).unwrap();
        let secret = [21_u8; 32];
        store.write_private_key(&secret).unwrap();
        let identity = crate::dataplane::Identity {
            public_key: PairSecret::from_private(&secret).unwrap().public(),
            port: 51821,
            compact_access: false,
            #[cfg(feature = "mesh-dns")]
            dns_names: false,
            key_rotation: false,
            authority_epoch: false,
            rotation_continuity: false,
        };
        let node = crate::node::Node::with_identity_and_store_for_test(identity, store);
        let bus = NetworkChanges::new();
        let plugin = crate::node_actions::MeshNodePlugin::from_node_at(node, &dir, Some(&bus));
        let manager = plugin.relays.as_ref().expect("relay manager");
        assert!(manager.runtime.get().is_none());

        let mut authority = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            authority.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let host_creds = authority.issue(Purpose::Host(HostId([21; 16])));
        let host_cert = host_creds.chain[0].as_ref().to_vec();
        let host_key = host_creds.key.secret_der().to_vec();
        let host_roots: Vec<Vec<u8>> = host_creds
            .roots
            .iter()
            .map(|root| root.as_ref().to_vec())
            .collect();
        let credentials: CredentialSource = Arc::new(move || {
            Ok(HostLeaf {
                certificate: host_cert.clone(),
                key: zeroize::Zeroizing::new(host_key.clone()),
                roots: host_roots.clone(),
                websocket: None,
            })
        });
        let start = PathsStart {
            relays: vec![RelayEntry {
                name: "relay.example.org".into(),
                addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                port: relay_port,
                websocket: false,
            }],
            generation: 1,
            identity: PathsIdentity::Leaf(credentials),
            reidentify: false,
        };
        {
            // Seed an approved list for this loopback-only network-change fixture.
            let mut state = lock(&manager.state);
            state.relays.clone_from(&start.relays);
            state.paths_generation = start.generation;
        }
        run_paths(plugin.owner.clone(), manager.state.clone(), start).await;

        let paths = lock(&manager.state)
            .paths
            .as_ref()
            .expect("run_paths installed RelayPaths")
            .running
            .clone();
        let target: SocketAddr = (Ipv4Addr::LOCALHOST, 51820).into();
        let mut peer = test_peer(22);
        peer.endpoint = Some(target);
        let host = label(NodeId(22));
        let mut updater = TestUpdater;
        let _ = paths
            .relay_with_endpoint(&mut updater, host, &peer)
            .await
            .unwrap();
        assert!(paths.fail_direct_proof_for_test(host));
        assert!(paths.is_direct_backed_off_for_test(host, target));

        // Sleep must not clear direct back-off.
        let _ = bus.publish(NetworkChangeKind::Sleep);
        // sleep: give the subscriber task a moment to process the Sleep event.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(paths.is_direct_backed_off_for_test(host, target));

        // Wake clears direct back-off through the production-wired bus.
        let _ = bus.publish(NetworkChangeKind::Wake);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if !paths.is_direct_backed_off_for_test(host, target) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Wake published on NetworkChanges did not clear direct back-off"
            );
            // sleep: poll until the bus subscriber processes Wake.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        paths.shutdown(false).await;
        relay.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
