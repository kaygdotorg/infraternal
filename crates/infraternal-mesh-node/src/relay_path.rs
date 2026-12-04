//! Relayed pairs through the userspace shim, and relay address observation, for seam C [163,185,313].
//!
//! Only pairs that cannot go direct come here. For each relayed peer the shim
//! binds one loopback UDP socket; once a relay link is active, it points the
//! selected data plane's endpoint at it. The engine sends peer ciphertext to
//! that socket; the shim prefixes the relay link id and sends it as one frame
//! over QUIC or HTTPS. Ciphertext arriving from the relay is sent from the same socket to
//! the engine's UDP port, so the engine authenticates it. The shim never sees
//! plaintext and never holds a mesh key.
//!
//! Session start on a new link (see `settle`): both ends keep an established
//! session and only move its endpoint to the shim. Without one, both ends drop
//! any direct-path attempt still in flight and wait without an endpoint, then
//! initiate through the shim, and the other end learns the shim's address from
//! that authenticated initiation. Moving the endpoint before a link exists would
//! send initiations into a shim that drops them. A userspace engine starts from
//! both ends, because the end that restarted or woke cannot know whether its peer
//! still holds the old session, and it settles crossing starts by itself; the
//! kernel engine starts from the lower key only (see
//! [`EndpointUpdater::starts_from_both_ends`]).
//!
//! Relay choice (#201, D185, D313 Q5): every node gets the same relay list and keeps
//! bounded connections to them. A relayed pair asks every live carrier for a link
//! and keeps every link it gets. The first usable link carries the pair at once.
//! When the relay offers both carriers, the HTTPS link can stand by for QUIC
//! within the connection budget (D402 Q7). While a pair has two or more links, it
//! measures them end to end with 12-byte probes (see [`probe_frame`]). The peer's
//! shim answers on the same link, so the round trip covers both legs and the
//! relay's own queueing, exactly what the pair's packets see. Both ends measure the
//! same quantity, so they settle on the same relay without a new relay message; for
//! the moment they disagree, either relay delivers, because a node accepts its peer's
//! packets on every link. The pair moves only on the shared rule in
//! [`infraternal_mesh::path_choice`]: a sustained win of at least max(5 ms, 15 %),
//! at most once per 10 s. The one exception is the first measured choice: when every
//! link has its first sample, a link that beats the unmeasured default (the lowest
//! index) by the margin takes over at once. A lost relay is left at once for the best
//! remaining link. When QUIC misses its active probe, a pre-linked HTTPS standby
//! can carry the pair immediately. A switch marker on that link lets the peer follow.
//! QUIC needs a fresh, sustained improvement to win the pair back.
//!
//! Probe rounds start only after the pair's own traffic, at most once per [`PROBE_INTERVAL`].
//! An active QUIC probe with a ready TCP sibling gets a one-shot failure deadline.
//! Its reply cancels the deadline. A settled idle pair has no probe wakeups (D81).
//!
//! The direct path is a candidate too (#220, [`crate::direct_probe`]). A pair that knows its
//! peer's direct endpoint probes it from the `WireGuard` port alongside its relay links and
//! feeds the answers into the same rule, so a direct path that works but is slower than a relay
//! loses, and a relayed pair whose direct path opens or turns out faster moves back. The rule's
//! direct preference applies: direct wins inside the margin, a relay needs the full margin. A
//! pair on the direct path keeps its relay links as standby only when some relay's own round
//! trip (which the QUIC connection measures for free) leaves room to beat the direct path;
//! otherwise it requests none. Probe rounds of such a pair start from inbound traffic on the
//! `WireGuard` port (the receive guard carries the clock), at one round per
//! [`PROBE_INTERVAL`] while a decision is open and one per [`STEADY_INTERVAL`] once every window
//! is sustained and steady, so an idle pair is never woken (D81). A peer that has never
//! answered a direct probe (an older node) is not judged: silence is not a slow path.
//!
//! Link requests name a pair by an opaque token, never by host (D402 Q8): both ends derive
//! it from their static-static X25519 secret and the relay's name ([`PairSecret`],
//! [`infraternal_plugin_relay::token::pair_token`]), so a relay cannot tell from a request
//! who the other end is, and
//! two relays see unrelated tokens for one pair. Callers still name pairs by a stable label
//! ([`HostId`]: the host uuid in fixtures, any stable 16-byte id in the node). The tokens come
//! from the peer's mesh public key as given when the pair was added and from this node's key
//! as given at start, so a link survives a key rotation (it forwards by link id) and a
//! reconnect asks for the same tokens; a caller that wants tokens under new keys releases the
//! pair and adds it again.
//!
//! A relay sees the probe's token and could answer for the peer to look faster than
//! it is. It cannot look faster than its own leg, which this node's QUIC connection
//! to it measures independently; relays already hold the deployment's server-purpose
//! certificate. Authenticating probes per pair is a later hardening step.

use super::relay_socket::ShimSocket;
use crate::{
    dataplane,
    direct_probe::{self, Answer, DirectProbes, ProbeOwner},
    pair_path::{PairDirectState, ProofOutcome, ProofToken},
    relay_list::RelayEntry,
};
use bytes::{BufMut, BytesMut};
use gotatun::x25519::{PublicKey as X25519PublicKey, StaticSecret};
use infraternal_mesh::path_choice::{
    Path, Samples, Selector, band, beats, first_choice, inside_band,
};
use infraternal_plugin_relay::{
    client::{Client, Notices},
    quinn, stream,
    tls::{ClientCredentials, Credentials},
    wire::{self, HostId, LinkId, Notice, Token},
};
use std::{
    collections::HashMap,
    future::pending,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{mpsc, watch},
    task::{AbortHandle, JoinHandle},
};

/// Largest `WireGuard` packet the shim reads: a mesh-MTU data packet is 1412.
const PACKET: usize = 1_500;
/// Reconnect backoff for a lost relay, doubling up to the maximum.
const BACKOFF: Duration = Duration::from_millis(250);
/// Maximum wait between attempts after a prolonged outage.
const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// Give an unreachable mobile relay a longer break between online dial attempts.
const MOBILE_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Maximum wait between attempts after a recent healthy connection.
const BACKOFF_RECENT_MAX: Duration = Duration::from_millis(250);
/// Longest wait between QUIC attempts while this relay's TCP standby is up. On a network that
/// blocks UDP the standby carries every pair, so retrying QUIC every few seconds would only
/// cost wakeups (a 5 s handshake attempt plus a 5 s pause, forever). Once UDP comes back the
/// pair returns to QUIC within this bound (J1399 P2-2).
const BACKOFF_WITH_STANDBY_MAX: Duration = Duration::from_secs(60);
/// How long a recently healthy connection gets faster retries.
const RECENT_HEALTH: Duration = Duration::from_secs(60);
/// Time allowed for one connection attempt.
const CONNECT: Duration = Duration::from_secs(5);
/// Give QUIC one short reachability window before trying HTTPS on a dual-transport relay.
const CONNECT_BEFORE_TCP: Duration = Duration::from_millis(1250);
/// An active QUIC pair has one second between rounds and this long to receive an answer.
/// Together they leave time to publish a pre-linked standby within D402's two seconds.
const STANDBY_PROBE_TIMEOUT: Duration = Duration::from_millis(650);
/// Most probes in a row a QUIC link may leave unanswered while data still arrives, before the
/// next miss counts after all (J1419 nit). One dropped probe under load is spared, as the
/// owner decided (2026-11-29, #580). A peer that keeps sending data but never answers any
/// probe (a broken probe path, or a link that only works one way) fails over within about
/// four deadlines instead of hiding the problem for good.
const MAX_SPARED_PROBES: u8 = 3;
/// Avoid letting a failed handshake wait through QUIC's longer idle timeout during quick recovery.
const CONNECT_RECENT: Duration = Duration::from_millis(750);
/// Least time between two checks of Quinn's live application-payload limit. Traffic starts
/// them, so an idle relay link checks nothing (D81).
const RELAY_MTU_CHECK: Duration = Duration::from_secs(1);
/// How long a new link may still change before the session start (`settle`).
const SETTLE: Duration = Duration::from_millis(25);
/// Least time between two probe rounds of one pair. Rounds ride on the pair's traffic, so
/// this caps probe cost at one small DATAGRAM per link per second while the pair is busy.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// Least time between two probe rounds of a pair whose every window is sustained and steady
/// (see [`PeerState::round_interval`]): five seconds keep a five-sample window 20 s wide, inside
/// the path rule's freshness limit of 30 s, so the pair still judges on fresh samples.
const STEADY_INTERVAL: Duration = Duration::from_secs(5);
/// A link probe unanswered for this long counts as a sample of this round trip, so a link
/// that silently stopped forwarding loses the comparison instead of keeping its old samples.
const PROBE_LOST: Duration = Duration::from_secs(2);
/// First payload byte of a link probe. `WireGuard` message types are 1–4 (little-endian, so
/// the first byte), so a probe can never be mistaken for ciphertext.
const PING: u8 = 0xF0;
/// First payload byte of the answer to a link probe; like [`PING`], never a `WireGuard` type.
const PONG: u8 = 0xF1;
/// Tell the peer to follow a failover on the same authenticated standby link.
const SWITCH_TO_STANDBY: u8 = 0xF2;
/// A link probe after the link id: kind, three zero bytes, a big-endian 64-bit token.
const PROBE_LEN: usize = 12;
/// Whether a pair cannot go direct after its endpoint-install grace period.
/// The kernel and caller timestamps share wall-clock time, so compare both
/// seconds and nanoseconds: an equal or older handshake cannot prove freshness,
/// while a later handshake (including one in the same second) proves the
/// direct path. One `WireGuard` handshake attempt is 5 s.
/// Hole punching (slice 3) and the #201 selector (slice 4) replace this with
/// proven candidates and measured paths; until then an unproven pair is
/// relayed.
#[must_use]
pub fn direct_failed(
    counters: Option<&crate::peer_stats::Counters>,
    endpoint_installed_at: SystemTime,
) -> bool {
    counters
        .and_then(|counters| {
            (counters.handshake_secs != 0).then(|| {
                UNIX_EPOCH.checked_add(Duration::new(
                    counters.handshake_secs,
                    counters.handshake_nanos,
                ))
            })
        })
        .flatten()
        .is_none_or(|handshake| handshake <= endpoint_installed_at)
}

/// A peer's mesh public key, the key its pair tokens come from.
pub type PeerKey = crate::policy::model::PublicKey;

/// This node's static mesh secret, held only to derive relay pair tokens (D402 Q8).
///
/// The pair secret is X25519(this node's static key, the peer's public key), the same value
/// at both ends and unknown to everyone else, relays included. It never leaves this type:
/// only the one-way token derived from it
/// ([`infraternal_plugin_relay::token::pair_token`]) is sent.
pub struct PairSecret {
    secret: StaticSecret,
    public: PeerKey,
}

impl PairSecret {
    /// Wrap this node's 32-byte static mesh private key.
    /// # Errors
    /// Refuses a key that is not 32 bytes.
    pub fn from_private(bytes: &[u8]) -> io::Result<Self> {
        let raw = zeroize::Zeroizing::new(
            <[u8; 32]>::try_from(bytes).map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let secret = StaticSecret::from(*raw);
        let public = crate::policy::model::PublicKey(*X25519PublicKey::from(&secret).as_bytes());
        Ok(Self { secret, public })
    }

    /// This node's own mesh public key; the lower key of a pair starts its relayed session.
    #[must_use]
    pub fn public(&self) -> PeerKey {
        self.public
    }

    /// The token this pair asks the relay named `relay` for. `None` for a peer key whose
    /// shared secret is all zero (a low-order point): no real peer has such a key, and its
    /// "secret" would be known to anyone.
    #[must_use]
    pub fn token(&self, peer: &PeerKey, relay: &str) -> Option<Token> {
        let shared = self.secret.diffie_hellman(&X25519PublicKey::from(peer.0));
        shared
            .was_contributory()
            .then(|| infraternal_plugin_relay::token::pair_token(shared.as_bytes(), relay))
    }
}

impl std::fmt::Debug for PairSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PairSecret([REDACTED])")
    }
}

/// One relay in the shared, ordered list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelaySpec {
    /// The relay's QUIC endpoint, when this node can resolve a usable address.
    pub address: Option<SocketAddr>,
    /// The relay entrance on the enrolled HTTPS origin is available.
    pub websocket: bool,
    /// The DNS name in the relay's server-purpose certificate.
    pub name: String,
}

/// Path changes, reported in the order they happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    RelayUp {
        relay: usize,
    },
    RelayDown {
        relay: usize,
    },
    /// Carrier slots changed after a relay-list update or a completed handoff.
    CarriersChanged,
    /// The relay a peer's packets now use; `None` while no relay links it.
    Active {
        peer: HostId,
        relay: Option<usize>,
    },
}

/// The established path of one registered shim, or a setup still in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishedPath {
    /// There is no active relay link or confirmed direct path yet.
    Pending,
    /// This pair has proven its direct endpoint.
    Direct,
    /// The slot of the relay link published to the packet path.
    Relay(usize),
}

/// Watches one connection's application-payload limit and reports changed inner route budgets.
#[derive(Default)]
struct RelayMtuTracker {
    /// The limit last reported, once one was; `seen` false means report the next one.
    last_limit: Option<usize>,
    seen: bool,
}

impl RelayMtuTracker {
    /// Return a new safe mesh MTU only when Quinn's current limit changes.
    fn update(&mut self, max_datagram_size: Option<usize>) -> Option<u16> {
        if self.seen && self.last_limit == max_datagram_size {
            return None;
        }
        self.last_limit = max_datagram_size;
        self.seen = true;
        Some(crate::mesh_mtu::for_relay_datagram(max_datagram_size))
    }

    /// Retry a failed route update on the next observation, even if Quinn's limit is unchanged.
    fn retry(&mut self) {
        self.seen = false;
    }
}

/// A callback that installs a relay-specific MTU or re-derives the direct endpoint MTU.
pub type RouteMtuUpdater = Arc<dyn Fn(Option<u16>) -> io::Result<()> + Send + Sync>;

/// Data-path counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub sent: u64,
    pub received: u64,
    /// Kernel packets for a peer with no active link.
    pub unlinked: u64,
    /// Packets larger than the relay connection's current DATAGRAM size.
    pub too_large: u64,
    /// Link probes this node sent to measure its relayed pairs' paths.
    pub probes_sent: u64,
    /// Peers' link probes this node answered.
    pub probes_answered: u64,
    /// Answers to this node's own probes that matched an outstanding probe.
    pub probe_answers: u64,
    /// Pairs moved to a measurably faster relay (failovers are not counted).
    pub switches: u64,
    /// Incoming relay datagrams inspected by the namespace fixture.
    #[cfg(feature = "test-support")]
    pub inbound_datagrams: u64,
    /// Incoming relay datagrams with an invalid framing header.
    #[cfg(feature = "test-support")]
    pub malformed_datagrams: u64,
    /// Incoming relay datagrams with no current link-id mapping.
    #[cfg(feature = "test-support")]
    pub unknown_links: u64,
    /// Incoming relay datagrams with no current peer shim.
    #[cfg(feature = "test-support")]
    pub unknown_peers: u64,
    /// Incoming relay datagrams refused by the connected loopback socket.
    #[cfg(feature = "test-support")]
    pub injection_errors: u64,
    /// Relay receive tasks that ended on a QUIC read error.
    #[cfg(feature = "test-support")]
    pub receive_errors: u64,
}

/// The live counters behind [`Stats`], updated lock-free from the data path.
#[derive(Default)]
struct Counters {
    sent: AtomicU64,
    received: AtomicU64,
    unlinked: AtomicU64,
    too_large: AtomicU64,
    probes_sent: AtomicU64,
    probes_answered: AtomicU64,
    probe_answers: AtomicU64,
    switches: AtomicU64,
    #[cfg(feature = "test-support")]
    inbound_datagrams: AtomicU64,
    #[cfg(feature = "test-support")]
    malformed_datagrams: AtomicU64,
    #[cfg(feature = "test-support")]
    unknown_links: AtomicU64,
    #[cfg(feature = "test-support")]
    unknown_peers: AtomicU64,
    #[cfg(feature = "test-support")]
    injection_errors: AtomicU64,
    #[cfg(feature = "test-support")]
    receive_errors: AtomicU64,
}

/// One node's transport to a relay. The relay table and pair tokens are independent of it.
enum Session {
    /// QUIC with unreliable datagrams and streamed control.
    Quic(Box<Client>),
    /// TLS/WebSocket with bounded frame queues.
    Tcp(stream::Client),
}

impl Session {
    /// Name this connection's transport for mesh diagnostics.
    fn transport(&self) -> &'static str {
        match self {
            Self::Quic(_) => "quic",
            Self::Tcp(_) => "websocket",
        }
    }

    /// Request the same link token on either carrier.
    async fn link(&self, token: Token) -> io::Result<()> {
        match self {
            Self::Quic(client) => client.link(token).await,
            Self::Tcp(client) => client.send(wire::Request::Link(token)),
        }
    }

    /// Withdraw a link request.
    async fn unlink(&self, token: Token) -> io::Result<()> {
        match self {
            Self::Quic(client) => client.unlink(token).await,
            Self::Tcp(client) => client.send(wire::Request::Unlink(token)),
        }
    }

    /// Queue an encrypted datagram without blocking the mesh socket.
    fn send_datagram(&self, packet: bytes::Bytes) -> Result<(), quinn::SendDatagramError> {
        match self {
            Self::Quic(client) => client.connection().send_datagram(packet),
            Self::Tcp(client) => client.send_datagram(packet),
        }
    }

    /// Read the next relayed datagram.
    async fn read_datagram(&self) -> io::Result<bytes::Bytes> {
        match self {
            Self::Quic(client) => client
                .connection()
                .read_datagram()
                .await
                .map_err(io::Error::other),
            Self::Tcp(client) => client.read_datagram().await,
        }
    }

    /// Largest ciphertext frame this session can send, including the link header.
    fn max_datagram_size(&self) -> Option<usize> {
        match self {
            Self::Quic(client) => client.connection().max_datagram_size(),
            Self::Tcp(_) => Some(stream::SEND_DATAGRAM_MAX),
        }
    }

    /// Measured relay-leg RTT for QUIC, where it can bound a candidate path.
    fn rtt(&self) -> Option<Duration> {
        match self {
            Self::Quic(client) => Some(client.connection().rtt()),
            Self::Tcp(_) => None,
        }
    }

    /// Keys for reflecting a UDP socket's public address exist only on QUIC.
    #[cfg(target_os = "linux")]
    fn probe_key(&self) -> Option<&infraternal_plugin_relay::probe::ProbeKey> {
        match self {
            Self::Quic(client) => Some(client.probe_key()),
            Self::Tcp(_) => None,
        }
    }

    /// Close the active relay transport.
    fn close(&self) {
        match self {
            Self::Quic(client) => client.close(),
            Self::Tcp(client) => client.close(),
        }
    }
}

/// Receive relay control notices in wire order on either transport.
enum SessionNotices {
    Quic(Notices),
    Tcp(mpsc::Receiver<Notice>),
}

impl SessionNotices {
    /// Return the next notice or signal that the carrier closed.
    async fn next(&mut self) -> Option<Notice> {
        match self {
            Self::Quic(notices) => notices.next().await,
            Self::Tcp(notices) => notices.recv().await,
        }
    }
}

/// Fresh handshakes once a relay carries again or forms a link after a network change.
#[path = "relay_path_carry.rs"]
mod carry;

/// Stable carrier slots for relay list handoff.
#[path = "relay_path_slots.rs"]
mod slots;

/// Holds a connected relay session and the peer links that use it.
struct Live {
    /// Relay slot that owns this connection.
    index: usize,
    client: Session,
    links: RwLock<HashMap<LinkId, HostId>>,
    /// Pair tokens requested on this carrier registration.
    requested: RwLock<HashMap<Token, HostId>>,
    /// The spec this connection actually dialed.
    target: slots::Target,
    /// Relayed datagrams and notices received, for a carrier with no transport counts.
    arrived: AtomicU64,
    /// Whether [`carry::watch`] waits for the next arrival here.
    awaited: AtomicBool,
    /// Milliseconds since [`Shared::epoch`] before which traffic starts no size check.
    next_mtu_check_ms: AtomicU64,
    /// Wakes [`watch_relay_mtu`] for a size check.
    mtu_check: tokio::sync::Notify,
}

impl Live {
    /// A connected session on relay slot `index`, with no links yet.
    fn new(index: usize, client: Session, target: slots::Target) -> Self {
        Self {
            index,
            client,
            links: RwLock::default(),
            requested: RwLock::default(),
            target,
            arrived: AtomicU64::new(0),
            awaited: AtomicBool::new(false),
            next_mtu_check_ms: AtomicU64::new(0),
            mtu_check: tokio::sync::Notify::new(),
        }
    }

    /// Traffic used this connection at `now`: check its size limit if none was checked within
    /// [`RELAY_MTU_CHECK`]. Between checks this is one atomic read.
    fn note_traffic(&self, now: Duration) {
        let now_ms = millis(now);
        let due = self.next_mtu_check_ms.load(Ordering::Relaxed);
        if now_ms >= due
            && self
                .next_mtu_check_ms
                .compare_exchange(
                    due,
                    now_ms.saturating_add(millis(RELAY_MTU_CHECK)),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            self.mtu_check.notify_one();
        }
    }
}

/// Allocate a distinct identity for each pair registration across relay path replacements.
static NEXT_PROBE_REGISTRATION: AtomicU64 = AtomicU64::new(0);

/// Tracks one peer's relay control state and active path callbacks.
struct Peer {
    host: HostId,
    /// Identifies this registration in the engine's shared probe queue.
    probe_registration: u64,
    /// The peer's mesh public key when it was added.
    key: PeerKey,
    /// Whether this end may start the pair's relayed session whatever the key order.
    both_start: bool,
    /// Moves the peer to the shim once a relay link is active (see `settle`).
    prepare_handshake: Arc<dyn Fn() -> io::Result<()> + Send + Sync>,
    /// Starts a handshake through the engine that owns this peer.
    handshake_starter: Arc<dyn Fn() + Send + Sync>,
    /// Sends a fresh handshake through the relay entrance now (see [`carry`]).
    rehandshake: Arc<dyn Fn() + Send + Sync>,
    /// Updates this peer's route from the live relay MTU, or re-derives its direct-path budget.
    route_mtu_updater: RouteMtuUpdater,
    /// For each direct address of the peer, what moves the engine's endpoint there, keeping
    /// the session; empty when the pair has no direct address. Replaced when the peer's
    /// addresses change (see [`RelayPaths::redirect`]).
    use_direct: Mutex<Vec<(SocketAddr, UseDirect)>>,
    /// Reinstalls the configured peer after these relay paths stop, including an endpoint-less
    /// peer whose last endpoint was the loopback shim.
    restore: Arc<dyn Fn() -> io::Result<()> + Send + Sync>,
    /// Connected loopback socket for receiving engine traffic and injecting relay traffic.
    socket: Arc<ShimSocket>,
    state: Mutex<PeerState>,
    /// Serializes MTU route writes and invalidates results from an older selected path.
    route_mtu_generation: Mutex<u64>,
    active: RwLock<Option<(Arc<Live>, LinkId)>>,
    /// The selected relay has been installed in the engine.
    relay_ready: AtomicBool,
    /// The data path has a handoff to confirm. Avoid the state lock on ordinary packets.
    handing_off: AtomicBool,
    /// Limits concurrent route refreshes after an oversized relay packet.
    refreshing_route_mtu: std::sync::atomic::AtomicBool,
    /// Milliseconds since [`Shared::epoch`] before which no probe round starts. Read on every
    /// sent packet without taking `state`, so the send path stays lock-free between rounds.
    next_round_ms: AtomicU64,
    /// Per relay slot: when this pair last received anything there, in microseconds since
    /// [`Shared::epoch`] plus one (zero means never). Written on every received datagram
    /// without taking `state`, so the receive path stays lock-free. A missed probe does not
    /// count while this shows the link still delivering (owner, 2026-11-29, #580).
    received_us: Box<[AtomicU64]>,
    /// Serializes endpoint changes and tracks which path work has been sent to the engine.
    publishing: tokio::sync::Mutex<Publication>,
    /// Every engine write of this registration passes here, until it is retired.
    writes: Arc<WriteGate>,
    /// The task that waits for the latest direct move's proof.
    proof: Mutex<Option<AbortHandle>>,
}

/// Admits the engine writes of one registration and refuses all of them once it is retired.
///
/// A write runs on a blocking thread and can outlive the task that asked for it, so holding the
/// publication lock alone is not enough. Each write keeps the gate from its check to its end:
/// after [`WriteGate::close`] returns, none is running and none can start, and a replacement
/// for the same peer, even with the same key, is the only writer.
#[derive(Default)]
struct WriteGate {
    /// Whether the registration is retired.
    retired: Mutex<bool>,
}

impl WriteGate {
    /// Run `write` unless the registration is retired.
    fn run<T>(&self, write: impl FnOnce() -> T) -> Option<T> {
        let retired = lock(&self.retired);
        (!*retired).then(write)
    }

    /// Wait for the running write, then refuse every later one.
    async fn close(self: &Arc<Self>) {
        let gate = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || *lock(&gate.retired) = true).await;
    }
}

/// Work tied to the last path published for a peer.
#[derive(Default)]
struct Publication {
    /// Last direct move sent to the engine, if any.
    direct: Option<ProofToken>,
    /// Invalidates delayed relay work after a direct move, link loss or new relay preparation.
    relay_start: u64,
    /// The registration was removed or its paths stopped: publish nothing more.
    retired: bool,
}

impl Peer {
    /// End every pending piece of work of a registration that left [`Shared::peers`].
    ///
    /// Under the publication lock it drops the links, the published relay and the waiting
    /// proof, and makes queued route writes, deadlines and relay starts stale. It returns once
    /// no engine write of this registration runs or can start. Returns the relay slots whose
    /// link or link request the caller still has to withdraw.
    async fn retire(&self) -> Vec<usize> {
        let mut turn = self.publishing.lock().await;
        turn.retired = true;
        turn.relay_start = turn.relay_start.wrapping_add(1);
        let requested = {
            let mut state = lock(&self.state);
            let requested = state.retire();
            advance_generation(self);
            requested
        };
        // A settle task that still sleeps must not send into the closed loopback socket.
        *write(&self.active) = None;
        self.end_proof();
        self.writes.close().await;
        requested
    }

    /// Stop waiting for the latest direct proof, which also ends the engine's work for it.
    fn end_proof(&self) {
        if let Some(proof) = lock(&self.proof).take() {
            proof.abort();
        }
    }

    /// Run one engine write on a blocking thread, unless this registration is retired.
    async fn engine_write<T: Send + 'static>(
        &self,
        write: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let gate = Arc::clone(&self.writes);
        tokio::task::spawn_blocking(move || gate.run(write))
            .await
            .ok()
            .flatten()
    }

    /// Return the published relay if the pair still wants a relay endpoint.
    fn current_relay(&self) -> Option<(Arc<Live>, LinkId)> {
        if lock(&self.state).on_direct() {
            return None;
        }
        read(&self.active).clone()
    }

    /// Record that relay slot `index` delivered a datagram for this pair at `now`.
    fn record_received(&self, index: usize, now: Duration) {
        if let Some(slot) = self.received_us.get(index) {
            let micros = u64::try_from(now.as_micros()).unwrap_or(u64::MAX - 1);
            slot.store(micros.saturating_add(1), Ordering::Relaxed);
        }
    }

    /// When relay slot `index` last delivered a datagram for this pair, if ever.
    fn last_received(&self, index: usize) -> Option<Duration> {
        let stored = self.received_us.get(index)?.load(Ordering::Relaxed);
        stored
            .checked_sub(1)
            .filter(|_| stored != 0)
            .map(Duration::from_micros)
    }
}

/// What a fired standby deadline should do (see [`PeerState::standby_deadline_fired`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeadlineVerdict {
    /// The probe went unanswered and nothing arrived on the link since: fail over.
    Switch,
    /// The probe went unanswered, but the link delivered data after it was sent. The probe is
    /// forgotten and the next round probes again at once.
    Spared,
    /// The deadline belongs to a probe or link that is no longer current.
    Stale,
}

/// One relayed pair's links, requests, measurements and choice, behind `Peer::state`.
///
/// Lock order: this state before `Peer::route_mtu_generation`, everywhere.
#[derive(Default)]
struct PeerState {
    /// Per relay index: the link there, and whether a request is outstanding.
    links: Vec<Option<LinkId>>,
    requested: Vec<bool>,
    /// TCP slots mapped to their preferred QUIC sibling.
    standby_for: Arc<[Option<usize>]>,
    /// QUIC that missed an answer. Its TCP sibling carries the pair until QUIC wins it back
    /// (see [`PeerState::reclaim_quic`]) or the QUIC link is replaced (see
    /// [`PeerState::link_changed`]).
    failed_quic: Option<usize>,
    /// The relay index and link id the data path uses.
    active: Option<(usize, LinkId)>,
    /// Keep the prior slot until the selected replacement forwards a data packet.
    handoff_from: Option<usize>,
    /// Per relay index: this pair's end-to-end round trips through the link there. Cleared
    /// whenever that link changes, so samples always describe the current link.
    rtt: Vec<Samples>,
    /// Per relay index: the outstanding probe's token and send time.
    probing: Vec<Option<(u64, Duration)>>,
    /// Per relay index: probes spared in a row because data kept arriving (see
    /// [`PeerState::standby_deadline_fired`]). An answered probe or a new link resets it.
    spared: Vec<u8>,
    /// One failure deadline, armed by active traffic and cancelled by the matching reply.
    standby_deadline: Option<(usize, AbortHandle)>,
    /// The measured rule's view of `active` and its dwell clock.
    selector: Selector,
    /// Whether the first measured choice was made since the pair last had nothing measured
    /// (see [`PeerState::first_measured`]).
    decided: bool,
    /// Direct-path state owned by [`PairDirectState`], or `None` when the pair has no
    /// direct addresses.
    direct: Option<PairDirectState>,
    /// The last direct epoch, retained while no addresses are configured.
    direct_epoch: u64,
    /// Whether a pair on the direct path asked its relays for standby links (see
    /// [`consider_relays`]). Until then it requests none.
    want_relay: bool,
    /// The registration was removed: no task may ask for links or select a path for it.
    retired: bool,
}

impl PeerState {
    /// Fresh state for a pair over `relays` relays: no link, no request, no samples.
    fn new(relays: usize) -> Self {
        Self {
            links: vec![None; relays],
            requested: vec![false; relays],
            standby_for: Arc::from([]),
            failed_quic: None,
            active: None,
            handoff_from: None,
            rtt: vec![Samples::default(); relays],
            probing: vec![None; relays],
            spared: vec![0; relays],
            standby_deadline: None,
            selector: Selector::default(),
            decided: false,
            direct: None,
            direct_epoch: 0,
            want_relay: false,
            retired: false,
        }
    }

    /// Release the former slot only on traffic carried by the selected replacement.
    fn confirm_handoff(&mut self, slot: usize) -> bool {
        self.active.is_some_and(|(active, _)| active == slot) && self.handoff_from.take().is_some()
    }

    /// Forget every link, request, probe and path of a removed registration and make its proof
    /// stale. Returns the relay slots that still hold a link or a request for it.
    fn retire(&mut self) -> Vec<usize> {
        self.retired = true;
        let held = (0..self.links.len())
            .filter(|&index| self.requested[index] || self.links[index].is_some())
            .collect();
        self.links.fill(None);
        self.requested.fill(false);
        self.probing.fill(None);
        self.active = None;
        if let Some((_, timer)) = self.standby_deadline.take() {
            timer.abort();
        }
        self.network_changed();
        held
    }

    /// The same state for a pair with a known direct endpoint. `on` says whether the direct
    /// path carries the pair now (a pair that has not been relayed) or a relay does.
    fn with_direct(mut self, endpoint: SocketAddr, on: bool) -> Self {
        self.direct = Some(PairDirectState::new(endpoint, on));
        if on {
            self.selector.start(Some(Path::Direct));
        }
        self
    }

    /// Set the peer's other direct candidate addresses.
    fn with_candidates(mut self, others: Vec<SocketAddr>) -> Self {
        if let Some(direct) = self.direct.as_mut() {
            direct.set_candidates(others);
        }
        self
    }

    /// Whether the direct path carries the pair.
    fn on_direct(&self) -> bool {
        self.direct.as_ref().is_some_and(PairDirectState::on_direct)
    }

    /// The direct addresses one probe round should ping at `now`.
    fn probe_targets(&self, now: Duration) -> Vec<SocketAddr> {
        self.direct
            .as_ref()
            .map_or_default(|direct| direct.probe_targets(now))
    }

    /// Whether a probe answer from canonical address `from` belongs to this pair's direct
    /// path at `now`, adopting another candidate when the active endpoint has been silent
    /// or is backed off.
    fn heard_from(&mut self, now: Duration, from: SocketAddr, lost: bool) -> bool {
        self.direct
            .as_mut()
            .is_some_and(|direct| direct.heard_from(now, from, lost))
    }

    /// Record one direct probe result at `now`. A loss counts only once the peer has answered
    /// before, so a peer without a responder is never judged slow.
    fn record_direct(&mut self, now: Duration, rtt: Duration, lost: bool) {
        if let Some(direct) = self.direct.as_mut() {
            direct.record_sample(now, rtt, lost);
        }
    }

    /// Leave the direct path and reset the path selector so `settle` moves the pair onto a
    /// relay. Returns `true` when the pair was on direct.
    fn leave_direct(&mut self) -> bool {
        let Some(direct) = self.direct.as_mut() else {
            return false;
        };
        if !direct.leave_direct() {
            return false;
        }
        self.selector.start(None);
        self.decided = false;
        true
    }

    /// Apply a network change to this pair's direct state. Returns `true` when that ended an
    /// unproven move, so the caller must settle the pair onto a relay.
    fn network_changed(&mut self) -> bool {
        let left = self
            .direct
            .as_mut()
            .is_some_and(PairDirectState::network_changed);
        if left {
            self.selector.start(None);
            self.decided = false;
        }
        left
    }

    /// Apply a completed direct-move handshake proof to this pair's direct state.
    fn finish_direct_proof(
        &mut self,
        token: ProofToken,
        succeeded: bool,
        now: Duration,
    ) -> ProofOutcome {
        let Some(direct) = self.direct.as_mut() else {
            return ProofOutcome::Stale;
        };
        let outcome = direct.finish_proof(token, succeeded, now);
        if matches!(outcome, ProofOutcome::Rejected { left_direct: true }) {
            self.selector.start(None);
            self.decided = false;
        }
        outcome
    }

    /// Handle a direct proof that the engine dropped before it finished, without backing off
    /// the address (#580, J1716).
    fn supersede_direct_proof(&mut self, token: ProofToken) -> ProofOutcome {
        let Some(direct) = self.direct.as_mut() else {
            return ProofOutcome::Stale;
        };
        let outcome = direct.supersede_proof(token);
        if matches!(outcome, ProofOutcome::Superseded { left_direct: true }) {
            self.selector.start(None);
            self.decided = false;
        }
        outcome
    }

    /// Replace the peer's direct addresses without restarting its relay. Returns `true`
    /// if the pair left the direct path and needs `settle`.
    ///
    /// When `addresses` is empty, any active direct path is left and `self.direct` is cleared
    /// so removed addresses are never probed or selected again (#580, P1-3).
    fn readdress(&mut self, addresses: &[SocketAddr]) -> bool {
        let Some((first, others)) = addresses.split_first() else {
            let left = self.leave_direct();
            if let Some(direct) = self.direct.take() {
                self.direct_epoch = direct.epoch();
            }
            return left;
        };
        if let Some(direct) = self.direct.as_mut() {
            let left = direct.readdress(addresses);
            if left {
                self.selector.start(None);
                self.decided = false;
            }
            left
        } else {
            let mut direct = PairDirectState::at_epoch(*first, false, self.direct_epoch);
            direct.set_candidates(others.to_vec());
            self.direct = Some(direct);
            false
        }
    }

    /// How long until the pair's next probe round: one [`PROBE_INTERVAL`] while a decision is
    /// open, [`STEADY_INTERVAL`] once every candidate's window is sustained and the newest
    /// direct sample sits inside the margin of its median. Pairs with no direct path keep the
    /// fixed interval they always had.
    fn round_interval(&self, now: Duration) -> Duration {
        // A peer that has never answered costs one ping per steady interval, not per second: it
        // may be an older node, or a path that has not opened. The first answer speeds it up.
        let Some(direct) = self.direct.as_ref().filter(|direct| direct.answered()) else {
            return STEADY_INTERVAL;
        };
        let linked = self
            .links
            .iter()
            .zip(&self.rtt)
            .filter(|(link, _)| link.is_some())
            .map(|(_, samples)| samples);
        let settled = std::iter::once(direct.samples())
            .chain(linked)
            .all(|samples| samples.sustained(now));
        let steady = direct.samples().median().is_some_and(|median| {
            direct
                .samples()
                .newest()
                .is_some_and(|newest| newest.abs_diff(median) <= band(median))
        });
        if settled && steady {
            STEADY_INTERVAL
        } else {
            PROBE_INTERVAL
        }
    }

    /// Whether any link of the pair has a round-trip sample.
    fn measured(&self) -> bool {
        self.rtt.iter().any(|samples| !samples.is_empty())
    }

    /// Prefer a live QUIC path over its warm TCP sibling when choosing without measurements.
    /// A failed QUIC path cannot regain priority from an unmeasured link or late reply.
    fn eligible(&self, index: usize) -> bool {
        if let Some(primary) = self.standby_for.get(index).copied().flatten() {
            return self.links[primary].is_none() || self.failed_quic == Some(primary);
        }
        self.failed_quic != Some(index) || self.tcp_link(index).is_none()
    }

    /// Find the pre-linked TCP sibling of this QUIC link.
    fn tcp_link(&self, index: usize) -> Option<(usize, LinkId)> {
        self.standby_for
            .iter()
            .zip(&self.links)
            .enumerate()
            .find_map(|(slot, (primary, link))| {
                link.filter(|_| *primary == Some(index))
                    .map(|id| (slot, id))
            })
    }

    /// Change carriers without withdrawing the pair's token or rebuilding its shim.
    fn use_tcp(&mut self, primary: usize, now: Duration) -> bool {
        let Some(standby) = self.tcp_link(primary) else {
            return false;
        };
        if self.active.is_none_or(|(index, _)| index != primary) {
            return false;
        }
        self.failed_quic = Some(primary);
        self.probing[primary] = None;
        self.rtt[primary].clear();
        self.decided = true;
        self.active = Some(standby);
        self.selector.install(Some(Path::Relay(standby.0)), now);
        true
    }

    /// Once every link has its first sample, make the first measured choice: leave the
    /// unmeasured default (the lowest index) at once for a link that beats it by the margin
    /// ([`first_choice`]). Returns `true` when `active` moved; the caller publishes.
    ///
    /// Without this a pair whose default relay is far waits for a full sustained window, and
    /// J1105's first perf run showed why that hurts: the near relay linked first, the default
    /// moved the pair to the far one, and keys paid 300 ms for 10 s. With equal links the
    /// default stays, so both ends of a pair keep agreeing on it.
    fn first_measured(&mut self, now: Duration) -> bool {
        if self.decided {
            return false;
        }
        let linked: Vec<(usize, LinkId, Duration)> = self
            .links
            .iter()
            .enumerate()
            .filter(|(index, _)| self.eligible(*index))
            .filter_map(|(index, link)| link.map(|id| (index, id)))
            .map(|(index, id)| (index, id, self.rtt[index].median()))
            .map_while(|(index, id, rtt)| rtt.map(|rtt| (index, id, rtt)))
            .collect();
        if linked.len()
            != self
                .links
                .iter()
                .enumerate()
                .filter(|(index, link)| link.is_some() && self.eligible(*index))
                .count()
        {
            return false;
        }
        self.decided = true;
        let Some((current, _)) = self.active else {
            return false;
        };
        let Some(&(_, _, current_rtt)) = linked.iter().find(|&&(index, _, _)| index == current)
        else {
            return false;
        };
        let Some(&(best, id, best_rtt)) =
            linked.iter().min_by_key(|&&(index, _, rtt)| (rtt, index))
        else {
            return false;
        };
        if best == current || !first_choice(Path::Relay(best), best_rtt, current_rtt) {
            return false;
        }
        self.active = Some((best, id));
        self.selector.install(Some(Path::Relay(best)), now);
        true
    }

    /// Record that relay `index`'s link changed: its samples and probe described the old one.
    fn link_changed(&mut self, index: usize) {
        // A replaced or lost QUIC link is not the one that missed a probe. Its successor
        // starts fresh, so the transport order (QUIC before TCP) applies again (J1399 P1-3).
        if self.failed_quic == Some(index) {
            self.failed_quic = None;
        }
        if let Some(spared) = self.spared.get_mut(index) {
            *spared = 0;
        }
        self.cancel_standby_deadline(index);
        if let Some(primary) = self.standby_for.get(index).copied().flatten() {
            // The QUIC probe was sent with a different standby state.
            self.cancel_standby_deadline(primary);
            self.probing[primary] = None;
        }
        self.rtt[index].clear();
        self.probing[index] = None;
    }

    /// Cancel the pending failure timer as soon as this QUIC link answers or is replaced.
    fn cancel_standby_deadline(&mut self, index: usize) {
        if self
            .standby_deadline
            .as_ref()
            .is_some_and(|(slot, _)| *slot == index)
            && let Some((_, timer)) = self.standby_deadline.take()
        {
            timer.abort();
        }
    }

    /// The link a pair without a usable active link should take: the lowest measured median,
    /// unmeasured links after measured ones, then the lowest index (the old fixed order).
    fn best_link(&self) -> Option<(usize, LinkId)> {
        self.links
            .iter()
            .enumerate()
            .filter(|(index, _)| self.eligible(*index))
            .filter_map(|(index, link)| link.map(|id| (index, id)))
            .min_by_key(|&(index, _)| (self.rtt[index].median().unwrap_or(Duration::MAX), index))
    }

    /// Decide what the standby deadline of probe `token` on QUIC slot `primary` (link `id`)
    /// means, given when that slot last delivered anything for the pair.
    ///
    /// D402 Q7 switches on the first unanswered probe. The owner amended how that probe counts
    /// (2026-11-29, #580): a probe missed while data is still arriving on the link is not a
    /// failure. Under load a probe DATAGRAM can be dropped like any other packet, and that
    /// moved working pairs to TCP. So when the link delivered after the probe was sent, the
    /// probe is dropped from `probing` (no loss sample) and the caller asks for the next round
    /// at once; the deadline of that probe then decides. A real outage stops delivery, so the
    /// next probe's deadline still switches: within one deadline plus one deadline of the cut.
    /// At most [`MAX_SPARED_PROBES`] misses in a row are spared; the next one switches even
    /// while data arrives, so a probe path that is dead for good cannot hide behind traffic.
    fn standby_deadline_fired(
        &mut self,
        primary: usize,
        id: LinkId,
        token: u64,
        last_received: Option<Duration>,
    ) -> DeadlineVerdict {
        let Some((pending, sent)) = self.probing[primary] else {
            return DeadlineVerdict::Stale;
        };
        if self.links[primary] != Some(id) || pending != token {
            return DeadlineVerdict::Stale;
        }
        let spared = self
            .spared
            .get(primary)
            .copied()
            .unwrap_or(MAX_SPARED_PROBES);
        if last_received.is_some_and(|received| received > sent) && spared < MAX_SPARED_PROBES {
            self.spared[primary] = spared + 1;
            self.probing[primary] = None;
            self.cancel_standby_deadline(primary);
            return DeadlineVerdict::Spared;
        }
        DeadlineVerdict::Switch
    }

    /// Move a pair back from the TCP standby to the QUIC link that failed over to it, once
    /// QUIC answers steadily again. The rule is the one the direct path gets against a relay
    /// ([`inside_band`]): after [`DWELL`](infraternal_mesh::path_choice::DWELL), a sustained
    /// QUIC window no slower than TCP's by more than the band wins. Without this, the usual
    /// "faster by the margin" rule kept equal-RTT pairs on TCP for good after one missed probe
    /// (J1399 P1-3). Lost probes are recorded as [`PROBE_LOST`] samples, so a QUIC link that
    /// is still broken never qualifies. Returns `true` when `active` moved.
    fn reclaim_quic(&mut self, now: Duration) -> bool {
        let Some(quic) = self.failed_quic else {
            return false;
        };
        let Some((standby, _)) = self.active else {
            return false;
        };
        if self.standby_for.get(standby).copied().flatten() != Some(quic)
            || !self.selector.dwell_over(now)
            || !inside_band(&self.rtt[quic], &self.rtt[standby], now)
        {
            return false;
        }
        // When the direct path would take over from the standby anyway, go there in one move
        // through the measured rule, not via QUIC and a second dwell (J1419 nit).
        let direct_wins = self
            .direct
            .as_ref()
            .filter(|direct| direct.can_choose(now))
            .is_some_and(|direct| {
                beats(
                    Path::Direct,
                    direct.samples(),
                    Path::Relay(standby),
                    &self.rtt[standby],
                    now,
                )
            });
        if direct_wins {
            return false;
        }
        let Some(id) = self.links[quic] else {
            return false;
        };
        self.failed_quic = None;
        self.active = Some((quic, id));
        self.selector.install(Some(Path::Relay(quic)), now);
        true
    }

    /// Ask the measured rule whether a faster link should carry the pair, and move `active`
    /// there if so. The caller holds the state lock and publishes when this returns `true`.
    fn choose(&mut self, now: Duration) -> bool {
        if self.reclaim_quic(now) {
            return true;
        }
        let mut candidates: Vec<(Path, &Samples)> = self
            .rtt
            .iter()
            .enumerate()
            // After failover, the original path may challenge TCP under the same dwell and
            // sustained RTT rule as any other recovery. Its pre-failure samples are gone.
            .filter(|(index, _)| {
                self.links[*index].is_some()
                    && (self.eligible(*index) || self.failed_quic == Some(*index))
            })
            .map(|(index, samples)| (Path::Relay(index), samples))
            .collect();
        let Self {
            links,
            selector,
            active,
            direct,
            ..
        } = self;
        if let Some(direct) = direct.as_ref().filter(|direct| direct.can_choose(now)) {
            candidates.push((Path::Direct, direct.samples()));
        }
        match selector.choose(now, candidates) {
            Some(Path::Relay(index)) => {
                let Some(id) = links[index] else {
                    return false;
                };
                // The pair left its TCP standby by the measured rule: the failure mark only
                // ever meant "this standby carries for a failed QUIC link". Kept, it would hold
                // probe rounds at one per second on the new path for good (J1419 P2-1).
                self.failed_quic = None;
                *active = Some((index, id));
                if let Some(direct) = direct.as_mut() {
                    let _ = direct.leave_direct();
                }
                true
            }
            Some(Path::Direct) => {
                // As above: on the direct path no QUIC link is failed over (J1419 P2-1).
                self.failed_quic = None;
                *active = None;
                if let Some(direct) = direct.as_mut() {
                    let _ = direct.enter_direct();
                }
                true
            }
            None => false,
        }
    }
}

/// How often this node's network changed, how often it woke from sleep, and when the latest
/// change was reported.
#[derive(Clone, Copy, Default)]
struct NetworkChange {
    /// Every change, wakes included.
    changes: u64,
    /// The changes that followed a sleep.
    wakes: u64,
    /// Monotonic time of the latest reported change, if any.
    at: Option<Instant>,
}

/// What one carrier attempt was built on: if either differs later, the carrier is stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Dialed {
    /// The wakes seen when the attempt started.
    wakes: u64,
    /// The local address the operating system would send from toward the relay; `None`
    /// with no route to it, or for a relay reached by name only.
    source: Option<IpAddr>,
}

impl Dialed {
    /// What an attempt for slot `index` would be built on now.
    ///
    /// A WebSocket-only relay with no resolved address and no QUIC sibling falls back to
    /// [`default_source`], so non-wake source-address changes still replace it (J1551 P3).
    fn now(shared: &Shared, index: usize) -> Self {
        let target = live(shared, index)
            .map(|live| live.target.clone())
            .or_else(|| shared.target(index));
        Self::for_target(shared, target.as_ref())
    }

    /// Snapshot the current host route for the target about to be dialed.
    fn for_target(shared: &Shared, target: Option<&slots::Target>) -> Self {
        let address = target.and_then(|target| {
            target.spec.address.or_else(|| {
                // The extra TCP slot reaches the same relay as its QUIC sibling.
                shared.target(target.standby_for?)?.spec.address
            })
        });
        Self {
            wakes: shared.network.borrow().wakes,
            source: address.and_then(source_toward).or_else(default_source),
        }
    }
}

/// The local address the operating system picks for packets to `target`, found by connecting
/// a UDP socket, which sends nothing.
#[must_use]
pub fn source_toward(target: SocketAddr) -> Option<IpAddr> {
    let local: SocketAddr = if target.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = std::net::UdpSocket::bind(local).ok()?;
    socket.connect(target).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// The local address the default route sends from, found the same way: no packet is sent.
/// `None` with no default route.
#[must_use]
pub fn default_source() -> Option<IpAddr> {
    // A documentation address: only the routing table is asked about it.
    source_toward(SocketAddr::from(([192, 0, 2, 1], 9)))
}

/// Wait until a network change leaves the carrier built on `dialed` stale: the host slept, or
/// packets to the relay would now leave from another address. A change that touches neither
/// keeps the carrier, so churning routes do not cut a working relay.
async fn stale(
    shared: &Shared,
    index: usize,
    changes: &mut watch::Receiver<NetworkChange>,
    dialed: Dialed,
) {
    while changes.changed().await.is_ok() {
        if Dialed::now(shared, index) != dialed {
            return;
        }
    }
    pending::<()>().await;
}

/// Window in which consecutive `stale()` relay replacements count as flapping and back off.
const STALE_WINDOW: Duration = Duration::from_secs(10);
/// Starting backoff for repeated rapid `stale()` relay replacements (J1551 P1).
const STALE_BACKOFF: Duration = Duration::from_millis(500);
/// Maximum backoff for repeated rapid `stale()` relay replacements (J1551 P1).
const STALE_BACKOFF_MAX: Duration = Duration::from_secs(8);

/// How long to wait before redialing after `replaces` consecutive `stale()` replacements
/// within [`STALE_WINDOW`]. The first replacement reconnects immediately (zero delay) so a
/// single wake or source change recovers within 1 s; repeated flaps back off exponentially.
fn stale_backoff(replaces: u32) -> Duration {
    if replaces <= 1 {
        Duration::ZERO
    } else {
        let shift = (replaces - 2).min(4);
        STALE_BACKOFF
            .saturating_mul(1_u32 << shift)
            .min(STALE_BACKOFF_MAX)
    }
}

/// What every task of one node's relay paths shares: identity, relay connections, peers,
/// counters and the clock the path rule reads.
struct Shared {
    /// This node's mesh public key; the lower key of a pair starts its session.
    local: PeerKey,
    /// Derives the pair tokens of new peers.
    secret: PairSecret,
    wg_port: u16,
    quic: Option<QuicDial>,
    /// Phones pause relay traffic offline and discard a carrier on every underlay change.
    underlay: Option<watch::Receiver<bool>>,
    /// Network changes this node was told about ([`RelayPaths::network_changed`]).
    network: watch::Sender<NetworkChange>,
    /// Shared per-relay-slot budget for post-change fresh rehandshakes ([`carry`]).
    carry: carry::Budget,
    fallback: Option<TcpFallback>,
    /// Stable carrier slots. A driver sleeps until its slot has a target.
    relays: Vec<slots::Slot>,
    /// The newest list accepted by the manager.
    desired: RwLock<Vec<RelaySpec>>,
    /// The relay list change last submitted to the slot watcher.
    list_revision: AtomicU64,
    /// Wakes after a peer starts carrying data or releases a slot.
    slot_changed: tokio::sync::Notify,
    live: Vec<RwLock<Option<Arc<Live>>>>,
    peers: RwLock<HashMap<HostId, Arc<Peer>>>,
    events: mpsc::Sender<Event>,
    counters: Counters,
    /// The zero of the monotonic clock the path rule reads ([`path_choice`](infraternal_mesh::path_choice)).
    epoch: Instant,
    /// Source of probe tokens. Tokens only match answers to probes; they are not secret.
    tokens: AtomicU64,
    /// The node's direct-path probes, when the owner gave them (see
    /// [`RelayPaths::with_direct_probes`]); without them pairs have relay candidates only.
    probes: OnceLock<DirectProbes>,
}

/// Builds a fresh client identity for each relay connection attempt.
type ClientConfigSource = Arc<dyn Fn() -> io::Result<quinn::ClientConfig> + Send + Sync>;

/// The UDP socket and fresh client identity used by the desktop's QUIC dials.
struct QuicDial {
    endpoint: quinn::Endpoint,
    config: ClientConfigSource,
}

/// The HTTPS fallback uses the enrolled origin and reads the current host leaf on every dial.
pub struct TcpFallback {
    /// Open the WebSocket on the enrolled server.
    pub open: stream::OpenCarrier,
    /// Load a fresh leaf and its deployment roots for the inner handshake.
    pub credentials: Arc<dyn Fn() -> io::Result<ClientCredentials> + Send + Sync>,
}

impl Shared {
    /// Read the current target of a stable carrier slot.
    fn target(&self, index: usize) -> Option<slots::Target> {
        self.relays.get(index)?.borrow().clone()
    }

    /// Read the relationship between a TCP standby slot and its QUIC primary.
    fn primary(&self, index: usize) -> Option<usize> {
        self.target(index)?.standby_for
    }

    /// Snapshot the slot relationships when registering a pair or changing the list.
    fn standbys(&self) -> Arc<[Option<usize>]> {
        (0..self.relays.len())
            .map(|index| self.primary(index))
            .collect()
    }

    /// A carrier removed from the desired list remains usable until its pair has moved.
    fn retiring(&self, index: usize, desired: &[RelaySpec]) -> bool {
        self.target(index)
            .is_some_and(|target| !slots::allowed(&target, desired))
    }

    /// Monotonic time since this node's relay paths started.
    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }
}

/// Read shared state, recovering the value if a previous reader or writer panicked.
fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Write shared state, recovering the value if a previous writer panicked.
fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Lock shared state, recovering the value if a previous holder panicked.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Maximum relays a node connects to at once: one home relay plus at most three standbys (D402 Q9).
pub const MAX_CONNECTED_RELAYS: usize = 4;

/// Resolve each listed relay to its first IPv4 address (the relay path is IPv4-only), bounded
/// to one home relay and at most three standby connections (D402 Q9).
pub async fn resolve_relays(relays: &[RelayEntry]) -> Vec<RelaySpec> {
    let mut specs = Vec::with_capacity(relays.len().min(MAX_CONNECTED_RELAYS));
    for relay in relays {
        if specs.len() >= MAX_CONNECTED_RELAYS {
            break;
        }
        let address = match relay.listed_ipv4() {
            Some(address) => Some(address),
            None => infraternal_plugin_api::name_lookup::lookup_protected(&relay.name, relay.port)
                .await
                .ok()
                .and_then(|found| found.into_iter().find(SocketAddr::is_ipv4)),
        };
        if address.is_some() || relay.websocket {
            specs.push(RelaySpec {
                address,
                websocket: relay.websocket,
                name: relay.name.clone(),
            });
        }
    }
    specs
}

/// Observes the public endpoint of the local `WireGuard` port through one relay.
#[cfg(target_os = "linux")]
pub trait RelayObserver {
    /// Send the authenticated probe from the engine's own port and verify the reply.
    fn observe(
        &self,
        key: &infraternal_plugin_relay::probe::ProbeKey,
        relay: std::net::SocketAddrV4,
    ) -> impl std::future::Future<Output = io::Result<SocketAddr>> + Send;
}

/// The relayed pairs of one node, over an ordered list of relays.
pub struct RelayPaths {
    shared: Arc<Shared>,
    drivers: Vec<JoinHandle<()>>,
    shims: Mutex<HashMap<HostId, JoinHandle<()>>>,
    /// Serializes shim creation, removal and shutdown so two judges cannot orphan a socket.
    add_peer_lock: tokio::sync::Mutex<()>,
    /// Once set, an old judge cannot attach a new shim to paths being replaced.
    stopped: AtomicBool,
}

/// Moves the engine's endpoint for one peer to one of its direct addresses, and returns
/// the proof of the move where the data plane can give one.
type UseDirect = Arc<dyn Fn() -> io::Result<Option<DirectProof>> + Send + Sync>;

/// Every direct address of a peer paired with the callback that moves the engine there.
type DirectMoves = Vec<(SocketAddr, UseDirect)>;

/// Waits for the handshake started over a new direct path: `Some(true)` if the peer answered
/// there, `Some(false)` if none completed within [`crate::pair_path::DIRECT_PROOF_WAIT`], or
/// `None` if the engine superseded the proof before it finished (no back-off; #580, J1716).
/// Dropping it ends the engine's work for it.
pub type DirectProof = Pin<Box<dyn Future<Output = Option<bool>> + Send>>;

/// Moves a peer to the direct address it was made for and starts a handshake there.
pub type DirectMove = Arc<dyn Fn() -> io::Result<DirectProof> + Send + Sync>;

/// Whether packets to `address` would come back to this node's own engine, which listens
/// on `port`: a peer may list an address this node has too, as two private networks often
/// do (#580). Connecting a socket to one of its own addresses sends from that address.
fn is_own_address(address: SocketAddr, port: u16) -> bool {
    let address = direct_probe::canonical(address);
    address.port() == port && source_toward(address) == Some(address.ip())
}

/// Every address `kernel`'s peer may answer at directly, its configured endpoint first,
/// then its other candidates, each with what moves the engine there. All are probed
/// while a relay carries the pair, so a direct path that works only through a candidate,
/// such as a LAN address, is found again. A data plane with a direct move proves it
/// with a handshake; otherwise moving back to the configured endpoint restores the peer,
/// and moving to a candidate starts a handshake there.
fn direct_moves(
    endpoint_updater: &mut impl EndpointUpdater,
    kernel: &dataplane::Peer,
    restore: &Arc<dyn Fn() -> io::Result<()> + Send + Sync>,
) -> io::Result<(Vec<SocketAddr>, DirectMoves)> {
    let mut addresses = Vec::new();
    for address in kernel
        .endpoint
        .into_iter()
        .chain(kernel.candidates.iter().copied())
    {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    let mut use_direct = Vec::with_capacity(addresses.len());
    for &address in &addresses {
        let there = dataplane::Peer {
            endpoint: Some(address),
            ..kernel.clone()
        };
        let move_there: UseDirect = if let Some(moved) = endpoint_updater.direct_move(&there)? {
            Arc::new(move || moved().map(Some))
        } else if Some(address) == kernel.endpoint {
            let restore = restore.clone();
            Arc::new(move || restore().map(|()| None))
        } else {
            let start = endpoint_updater.handshake_starter(&there)?;
            Arc::new(move || {
                start();
                Ok(None)
            })
        };
        use_direct.push((address, move_there));
    }
    Ok((addresses, use_direct))
}

/// The selected data plane's relay callbacks for one configured peer (see `settle`).
pub trait EndpointUpdater {
    /// Return a callback that moves an established session to the peer's shim endpoint,
    /// or resets an unestablished peer to an endpoint-less responder.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    fn handshake_preparer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>>;

    /// Return a callback that starts a handshake through the selected data plane.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    fn handshake_starter(&self, peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>>;

    /// Return a callback that sends a fresh handshake to this peer now, even while an
    /// earlier initiation is unanswered or a session is live: the relay paths call it when
    /// a relay carries again or forms a link shortly after a network change. The default
    /// falls back to the handshake starter.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    fn rehandshake(&self, peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.handshake_starter(peer)
    }

    /// Whether each end of a pair may start a relayed session, whatever the order of
    /// their keys. An end that restarted or woke must be able to start at once, since
    /// its peer may hold the old session and then never starts. Only a data plane
    /// whose start does not disturb a live session returns `true`; the kernel engine
    /// resets the peer to start, so it keeps the lower-key rule.
    fn starts_from_both_ends(&self) -> bool {
        false
    }

    /// Return a callback that writes this peer's route budget for a direct or relayed path.
    fn route_mtu_updater(&self, peer: &dataplane::Peer) -> RouteMtuUpdater;

    /// Return a callback that moves the engine's endpoint for this peer to the direct
    /// address `peer.endpoint`, without treating it as relayed, and starts a handshake
    /// there. A pair stays on a direct path only if that handshake completes: probes
    /// prove that something answers at an address, not that it is this peer. `None`
    /// (the default) where the data plane cannot do this; the move then stands on the
    /// probes alone.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    fn direct_move(&self, _peer: &dataplane::Peer) -> io::Result<Option<DirectMove>> {
        Ok(None)
    }

    /// Return a callback that restores the configured peer after the relay shim stops.
    /// # Errors
    /// Reports a stopped or unavailable data plane.
    fn restorer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.handshake_preparer(peer)
    }
}

#[cfg(target_vendor = "apple")]
impl<H: crate::engine::node::NodeHost> EndpointUpdater for crate::engine::node::Node<H> {
    fn direct_move(&self, peer: &dataplane::Peer) -> io::Result<Option<DirectMove>> {
        self.relay_direct_move(peer).map(Some)
    }

    fn starts_from_both_ends(&self) -> bool {
        self.relay_starts_from_both_ends()
    }

    fn rehandshake(&self, peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.relay_rehandshake(peer)
    }

    fn handshake_starter(&self, peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        self.relay_handshake_starter(peer)
    }

    fn handshake_preparer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.relay_handshake_preparer(peer)
    }

    fn route_mtu_updater(&self, peer: &dataplane::Peer) -> RouteMtuUpdater {
        self.relay_route_mtu_updater(peer)
    }

    fn restorer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.relay_endpoint_restorer(peer)
    }
}

impl RelayPaths {
    /// Start connecting to every relay. `secret` is this node's mesh key, for pair tokens.
    /// Events go to `events`; a full queue drops them.
    /// # Errors
    /// Fails on an invalid identity or if no client socket can be bound.
    pub fn start(
        secret: PairSecret,
        wg_port: u16,
        relays: Vec<RelaySpec>,
        credentials: Credentials,
        events: mpsc::Sender<Event>,
    ) -> io::Result<Self> {
        let config = infraternal_plugin_relay::tls::client_config(credentials)?;
        Self::start_with_config_source(secret, wg_port, relays, move || Ok(config.clone()), events)
    }

    /// Start relay paths using credentials that are re-read for each new QUIC connection.
    /// # Errors
    /// Fails if the initial credentials cannot build a client configuration or if no client
    /// socket can be bound.
    pub(crate) fn start_with_config_source(
        secret: PairSecret,
        wg_port: u16,
        relays: Vec<RelaySpec>,
        config: impl Fn() -> io::Result<quinn::ClientConfig> + Send + Sync + 'static,
        events: mpsc::Sender<Event>,
    ) -> io::Result<Self> {
        Self::start_with_fallback(secret, wg_port, relays, config, None, events)
    }

    /// Start relay paths with the enrolled HTTPS transport available for opted-in relays.
    /// # Errors
    /// Fails if the identity is invalid or the QUIC socket cannot be bound.
    pub fn start_with_fallback(
        secret: PairSecret,
        wg_port: u16,
        relays: Vec<RelaySpec>,
        config: impl Fn() -> io::Result<quinn::ClientConfig> + Send + Sync + 'static,
        fallback: Option<TcpFallback>,
        events: mpsc::Sender<Event>,
    ) -> io::Result<Self> {
        // Check the current leaf before installing paths. Later attempts refresh it.
        let _ = config()?;
        let quic = QuicDial {
            endpoint: quinn::Endpoint::client((Ipv4Addr::UNSPECIFIED, 0).into())?,
            config: Arc::new(config),
        };
        Ok(Self::spawn(
            secret,
            wg_port,
            relays,
            Some(quic),
            fallback,
            events,
            None,
        ))
    }

    /// Start one HTTPS relay on the enrolled origin without opening a relay UDP socket.
    /// The caller runs this on a Tokio runtime with timers and I/O.
    #[must_use]
    pub fn start_stream(
        secret: PairSecret,
        wg_port: u16,
        name: String,
        carrier: TcpFallback,
        events: mpsc::Sender<Event>,
        underlay: watch::Receiver<bool>,
    ) -> Self {
        let relays = vec![RelaySpec {
            address: None,
            websocket: true,
            name,
        }];
        Self::spawn(
            secret,
            wg_port,
            relays,
            None,
            Some(carrier),
            events,
            Some(underlay),
        )
    }

    /// Start the configured paths and create a standby slot for dual-carrier relays.
    fn spawn(
        secret: PairSecret,
        wg_port: u16,
        relays: Vec<RelaySpec>,
        quic: Option<QuicDial>,
        fallback: Option<TcpFallback>,
        events: mpsc::Sender<Event>,
        underlay: Option<watch::Receiver<bool>>,
    ) -> Self {
        let slots = slots::initial(&relays, fallback.is_some());
        let shared = Arc::new(Shared {
            local: secret.public(),
            secret,
            wg_port,
            quic,
            underlay,
            network: watch::channel(NetworkChange::default()).0,
            carry: carry::Budget::new(slots.len()),
            fallback,
            live: slots.iter().map(|_| RwLock::new(None)).collect(),
            relays: slots,
            desired: RwLock::new(relays),
            list_revision: AtomicU64::new(0),
            slot_changed: tokio::sync::Notify::new(),
            peers: RwLock::new(HashMap::new()),
            events,
            counters: Counters::default(),
            epoch: Instant::now(),
            tokens: AtomicU64::new(token_seed()),
            probes: OnceLock::new(),
        });
        let mut drivers: Vec<_> = (0..shared.relays.len())
            .map(|index| tokio::spawn(drive(shared.clone(), index)))
            .collect();
        drivers.push(tokio::spawn(carry::watch(shared.clone())));
        drivers.push(tokio::spawn(watch_slots(shared.clone())));
        Self {
            shared,
            drivers,
            shims: Mutex::new(HashMap::new()),
            add_peer_lock: tokio::sync::Mutex::new(()),
            stopped: AtomicBool::new(false),
        }
    }

    /// Apply a new list on the existing drivers and shims without redialing live carriers.
    pub fn replace_relays(&self, relays: Vec<RelaySpec>) {
        *write(&self.shared.desired) = relays;
        self.shared.list_revision.fetch_add(1, Ordering::Release);
        self.shared.slot_changed.notify_one();
    }

    /// Find the advertised name for a selected carrier, including one finishing a handoff.
    pub fn relay_name(&self, index: usize) -> Option<String> {
        Some(live(&self.shared, index)?.target.spec.name.clone())
    }

    /// Read the live carriers for a relay without relying on its position in the new list.
    pub fn transport_named(&self, name: &str) -> Option<&'static str> {
        let active = read(&self.shared.peers).values().find_map(|peer| {
            let active = read(&peer.active);
            let (live, _) = active.as_ref()?;
            (live.target.spec.name == name).then(|| live.client.transport())
        });
        active.or_else(|| {
            (0..self.shared.relays.len())
                .filter_map(|index| live(&self.shared, index))
                .find(|live| live.target.spec.name == name)
                .map(|live| live.client.transport())
        })
    }

    /// Whether any live pair still depends on a carrier outside the desired list.
    pub fn handoff_pending(&self) -> bool {
        let desired = read(&self.shared.desired);
        read(&self.shared.peers).values().any(|peer| {
            let state = lock(&peer.state);
            state.handoff_from.is_some()
                || state.active.is_some_and(|(index, _)| {
                    live(&self.shared, index).is_none_or(|live| {
                        !desired.iter().any(|spec| {
                            spec.name == live.target.spec.name
                                && match live.client {
                                    Session::Quic(_) => spec.address == live.target.spec.address,
                                    Session::Tcp(_) => spec.websocket,
                                }
                        })
                    })
                })
        })
    }

    /// Relay `peer`: bind its shim socket and ask the live relays for a link. The data
    /// plane's endpoint moves to the shim once a link is active (see `settle`).
    /// # Errors
    /// Fails if the socket cannot be bound or the selected data plane is stopped.
    pub async fn relay_with_endpoint(
        &self,
        endpoint_updater: &mut impl EndpointUpdater,
        peer: HostId,
        kernel: &dataplane::Peer,
    ) -> io::Result<SocketAddr> {
        self.add_peer(endpoint_updater, peer, kernel, false).await
    }

    /// Watch a pair that is on its direct path: probe its direct endpoint (`kernel.endpoint`)
    /// from the `WireGuard` port and move the pair to a relay only when the path rule finds a
    /// relay measurably faster. No relay link is requested until some relay's own round trip
    /// leaves room to win (see [`consider_relays`]), and nothing is sent while the pair is idle.
    /// Needs [`RelayPaths::with_direct_probes`]; without probes it only registers the pair.
    /// # Errors
    /// Fails if the shim socket cannot be bound or the selected data plane is stopped.
    pub async fn watch_direct(
        &self,
        endpoint_updater: &mut impl EndpointUpdater,
        peer: HostId,
        kernel: &dataplane::Peer,
    ) -> io::Result<SocketAddr> {
        self.add_peer(endpoint_updater, peer, kernel, true).await
    }

    /// Register `peer` with a shim socket. `standby` leaves the pair on the direct path with no
    /// relay link requested; otherwise the pair is relayed at once and the direct path (if
    /// `kernel` has an endpoint) is probed as a candidate to move back to.
    async fn add_peer(
        &self,
        endpoint_updater: &mut impl EndpointUpdater,
        peer: HostId,
        kernel: &dataplane::Peer,
        standby: bool,
    ) -> io::Result<SocketAddr> {
        let _serial = self.add_peer_lock.lock().await;
        if self.stopped.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        // Tokens from the key the peer's sessions use now: during a key overlap that is the
        // previous key until the switch (`previous_active`), the same choice as its routes.
        let key = kernel.active_key();
        if let Some(target) =
            (0..self.shared.relays.len()).find_map(|index| self.shared.target(index))
            && self.shared.secret.token(&key, &target.spec.name).is_none()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let existing = { read(&self.shared.peers).get(&peer).cloned() };
        let mut expected_addresses = Vec::new();
        for address in kernel
            .endpoint
            .into_iter()
            .chain(kernel.candidates.iter().copied())
        {
            if !expected_addresses.contains(&address) {
                expected_addresses.push(address);
            }
        }
        if let Some(existing) = existing {
            let (existing_addresses, on_direct) = {
                let state = lock(&existing.state);
                (
                    state
                        .direct
                        .as_ref()
                        .map_or_default(PairDirectState::all_addresses),
                    state.on_direct(),
                )
            };
            if existing.key == key
                && existing_addresses == expected_addresses
                && on_direct == standby
            {
                // A previous request can fail before it reaches the relay. Retry
                // at the caller's next opportunity without replacing the shim.
                if !standby {
                    request_everywhere(&self.shared, &existing).await;
                    let needs_endpoint = read(&existing.active).is_some()
                        && !existing.relay_ready.load(Ordering::Acquire);
                    if needs_endpoint {
                        publish(&self.shared, &existing, true).await;
                    }
                }
                return existing.socket.local_addr();
            }
            self.release_locked(peer).await;
        }
        // Connected: only the selected engine's UDP socket can feed this shim. Do not
        // update the peer endpoint until settle confirms an active relay; updating both
        // endpoints while the direct path is still pending starts crossed handshakes.
        let socket = Arc::new(ShimSocket::bind(self.shared.wg_port)?);
        let local = socket.local_addr()?;
        let relayed_peer = dataplane::Peer {
            endpoint: Some(local),
            ..kernel.clone()
        };
        let prepare_handshake = endpoint_updater.handshake_preparer(&relayed_peer)?;
        let handshake_starter = endpoint_updater.handshake_starter(&relayed_peer)?;
        let rehandshake = endpoint_updater.rehandshake(&relayed_peer)?;
        let both_start = endpoint_updater.starts_from_both_ends();
        let route_mtu_updater = endpoint_updater.route_mtu_updater(kernel);
        let restore = endpoint_updater.restorer(kernel)?;
        let (addresses, use_direct) = direct_moves(endpoint_updater, kernel, &restore)?;
        let relays = self.shared.relays.len();
        let mut state = PeerState::new(relays);
        state.standby_for = self.shared.standbys();
        if let Some((&first, others)) = addresses.split_first() {
            state = state
                .with_direct(first, standby)
                .with_candidates(others.to_vec());
        }
        let shim = Arc::new(Peer {
            host: peer,
            probe_registration: NEXT_PROBE_REGISTRATION.fetch_add(1, Ordering::Relaxed),
            key,
            both_start,
            prepare_handshake,
            handshake_starter,
            rehandshake,
            route_mtu_updater,
            use_direct: Mutex::new(use_direct),
            restore,
            socket,
            route_mtu_generation: Mutex::new(0),
            state: Mutex::new(state),
            active: RwLock::new(None),
            relay_ready: AtomicBool::new(false),
            handing_off: AtomicBool::new(false),
            refreshing_route_mtu: std::sync::atomic::AtomicBool::new(false),
            next_round_ms: AtomicU64::new(0),
            received_us: (0..relays).map(|_| AtomicU64::new(0)).collect(),
            publishing: tokio::sync::Mutex::default(),
            writes: Arc::default(),
            proof: Mutex::default(),
        });
        write(&self.shared.peers).insert(peer, shim.clone());
        let task = tokio::spawn(outbound(self.shared.clone(), shim.clone()));
        lock(&self.shims).insert(peer, task);
        if standby {
            if let Some(probes) = self.shared.probes.get() {
                probes.want_round_in(Duration::ZERO);
            }
        } else {
            request_everywhere(&self.shared, &shim).await;
        }
        Ok(local)
    }

    /// Give this node's direct-path probes to the relay paths and start the two tasks that run
    /// them: one starts rounds when inbound traffic says one is due, the other turns finished
    /// probes into samples for the path rule. Without this call pairs choose between relays only.
    #[must_use]
    pub fn with_direct_probes(self, probes: DirectProbes, answers: mpsc::Receiver<Answer>) -> Self {
        self.with_retained_direct_probes(probes, Arc::new(tokio::sync::Mutex::new(answers)))
    }

    /// Use the engine's stable answer queue when the provider replaces its relay paths.
    /// An old reader releases the queue when its relay paths shut down.
    #[must_use]
    pub fn with_retained_direct_probes(
        mut self,
        probes: DirectProbes,
        answers: Arc<tokio::sync::Mutex<mpsc::Receiver<Answer>>>,
    ) -> Self {
        if self.shared.probes.set(probes.clone()).is_err() {
            return self;
        }
        self.drivers.push(tokio::spawn(direct_rounds(
            self.shared.clone(),
            probes.clone(),
        )));
        self.drivers.push(tokio::spawn(direct_answers(
            self.shared.clone(),
            probes,
            answers,
        )));
        self
    }

    /// The median direct round trip of `peer`, and whether the direct path carries it now.
    /// `None` when the pair has no direct path or no answer yet. For diagnostics and fixtures.
    #[must_use]
    pub fn direct(&self, peer: HostId) -> Option<(Duration, bool)> {
        let shim = read(&self.shared.peers).get(&peer).cloned()?;
        let state = lock(&shim.state);
        let direct = state.direct.as_ref()?;
        Some((direct.samples().median()?, direct.on_direct()))
    }

    /// Update the direct addresses probed for `peer` without restarting its relay links
    /// (#580, J1481 finding 10). A pair currently on direct stays there while its active
    /// endpoint is still listed; otherwise it leaves direct and probes the new addresses.
    /// # Errors
    /// Reports a stopped or unavailable data plane when building direct-move callbacks.
    pub async fn redirect(
        &self,
        endpoint_updater: &mut impl EndpointUpdater,
        peer: HostId,
        kernel: &dataplane::Peer,
    ) -> io::Result<()> {
        let _serial = self.add_peer_lock.lock().await;
        let Some(shim) = read(&self.shared.peers).get(&peer).cloned() else {
            return Ok(());
        };
        let (addresses, use_direct) = direct_moves(endpoint_updater, kernel, &shim.restore)?;
        *lock(&shim.use_direct) = use_direct;
        let left_direct = lock(&shim.state).readdress(&addresses);
        shim.next_round_ms.store(0, Ordering::Relaxed);
        if let Some(probes) = self.shared.probes.get() {
            probes.want_round_in(Duration::ZERO);
        }
        if left_direct {
            shim.end_proof();
            settle(&self.shared, &shim).await;
        }
        Ok(())
    }

    /// Move `peer` off its direct path onto a relay without waiting for direct probes to
    /// time out, advancing the proof epoch so any in-flight proof is ignored (#580).
    pub async fn leave_direct(&self, peer: HostId) {
        let Some(shim) = read(&self.shared.peers).get(&peer).cloned() else {
            return;
        };
        let left = lock(&shim.state).leave_direct();
        if left {
            shim.end_proof();
            settle(&self.shared, &shim).await;
        }
    }

    /// Subscribe these relay paths to the host [`NetworkChanges`](infraternal_plugin_api::network_change::NetworkChanges) bus (#580).
    ///
    /// Every wake or network-change event (`kind.is_recovery_trigger()`) advances each
    /// pair's direct proof epoch, clears direct-address back-offs, and wakes relay recovery.
    /// A sleep notice leaves both paths alone.
    #[must_use]
    pub fn with_network_changes(
        mut self,
        changes: &infraternal_plugin_api::network_change::NetworkChanges,
    ) -> Self {
        let shared = self.shared.clone();
        let mut receiver = changes.subscribe();
        self.drivers.push(tokio::spawn(async move {
            while let Some(event) = receiver.recv().await {
                if event.kind.is_recovery_trigger() {
                    let woke = matches!(
                        event.kind,
                        infraternal_plugin_api::network_change::NetworkChangeKind::Wake
                    );
                    apply_network_change(&shared, woke);
                }
            }
        }));
        self
    }

    /// Tell every relay driver that the host's network changed. After a wake (`woke`) or when
    /// the local source address toward a relay changed, that relay's connection is replaced at
    /// once and any retry backoff is cleared; a change that leaves the path intact keeps the
    /// live connection. Every change also invalidates direct proofs and clears their back-offs.
    pub fn network_changed(&self, woke: bool) {
        apply_network_change(&self.shared, woke);
    }

    /// Stop relaying `peer`: withdraw its requests and close its shim socket.
    /// The caller installs whatever endpoint replaces the shim.
    pub async fn release(&self, peer: HostId) {
        let _serial = self.add_peer_lock.lock().await;
        self.release_locked(peer).await;
    }

    /// Release `peer` only if it still owns `expected`; a stale judge cannot remove a newer
    /// generation's shim after its relay setup finishes.
    pub async fn release_if(&self, peer: HostId, expected: SocketAddr) {
        let _serial = self.add_peer_lock.lock().await;
        let matches = read(&self.shared.peers)
            .get(&peer)
            .and_then(|shim| shim.socket.local_addr().ok())
            == Some(expected);
        if matches {
            self.release_locked(peer).await;
        }
    }

    /// Remove the shim and withdraw outstanding requests. Caller holds `add_peer_lock`.
    async fn release_locked(&self, peer: HostId) {
        let Some(shim) = write(&self.shared.peers).remove(&peer) else {
            return;
        };
        let requested = shim.retire().await;
        carry::forget(&self.shared, peer);
        if let Some(task) = lock(&self.shims).remove(&peer) {
            task.abort();
        }
        for index in requested {
            if let Some(live) = live(&self.shared, index)
                && let Some(token) = self.shared.secret.token(&shim.key, &live.target.spec.name)
            {
                write(&live.requested).remove(&token);
                let _ = live.client.unlink(token).await;
            }
        }
        self.shared.slot_changed.notify_one();
    }

    /// The relay index a peer's packets use now.
    #[must_use]
    pub fn active(&self, peer: HostId) -> Option<usize> {
        read(&self.shared.peers)
            .get(&peer)
            .and_then(|shim| lock(&shim.state).active.map(|(index, _)| index))
    }

    /// The carrier published to the peer's packet path, with its slot. Reading both
    /// together avoids mixing a selected slot with a replacement connection.
    #[must_use]
    pub fn active_carrier(&self, peer: HostId) -> Option<(usize, &'static str)> {
        let peers = read(&self.shared.peers);
        let active = read(&peers.get(&peer)?.active);
        let (live, _) = active.as_ref()?;
        Some((live.index, live.client.transport()))
    }

    /// Read the live decision for the caller's shim, rejecting stale registrations.
    #[must_use]
    pub fn published_path(&self, peer: HostId, endpoint: SocketAddr) -> Option<PublishedPath> {
        let peers = read(&self.shared.peers);
        let shim = peers.get(&peer)?;
        if shim.socket.local_addr().ok()? != endpoint {
            return None;
        }
        let active = read(&shim.active).as_ref().map(|(live, _)| live.index);
        if let Some(slot) = active {
            return Some(if shim.relay_ready.load(Ordering::Acquire) {
                PublishedPath::Relay(slot)
            } else {
                PublishedPath::Pending
            });
        }
        let direct = lock(&shim.state)
            .direct
            .as_ref()
            .is_some_and(PairDirectState::confirmed_direct);
        Some(if direct {
            PublishedPath::Direct
        } else {
            PublishedPath::Pending
        })
    }

    /// The median end-to-end round trip of `peer`'s link on each relay, by relay index:
    /// `None` where it has no link or no answered probe yet. For diagnostics and fixtures.
    #[must_use]
    pub fn rtt(&self, peer: HostId) -> Vec<Option<Duration>> {
        read(&self.shared.peers).get(&peer).map_or_default(|shim| {
            let state = lock(&shim.state);
            state
                .links
                .iter()
                .zip(&state.rtt)
                .map(|(link, samples)| link.and(samples.median()))
                .collect()
        })
    }

    /// Ask relay `index` which public address it sees for this node's
    /// `WireGuard` port, through `observer`.
    /// # Errors
    /// Fails if the relay is not connected, is not IPv4, or never answers.
    #[cfg(target_os = "linux")]
    pub async fn observe(
        &self,
        observer: &impl RelayObserver,
        index: usize,
    ) -> io::Result<SocketAddr> {
        let live = self
            .shared
            .live
            .get(index)
            .and_then(|slot| read(slot).clone())
            .ok_or(io::ErrorKind::NotConnected)?;
        let Some(SocketAddr::V4(address)) = live.target.spec.address else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let key = live.client.probe_key().ok_or(io::ErrorKind::Unsupported)?;
        observer.observe(key, address).await
    }

    /// Map a carrier slot back to the relay that advertised it.
    pub fn relay_index(&self, index: usize) -> usize {
        self.shared.primary(index).unwrap_or(index)
    }

    /// The transport connected at this slot.
    pub fn carrier(&self, index: usize) -> Option<&'static str> {
        Some(live(&self.shared, index)?.client.transport())
    }

    /// The relay's live transport, preferring the carrier currently serving a pair.
    pub fn transport(&self, index: usize) -> Option<&'static str> {
        let active = read(&self.shared.peers).values().find_map(|peer| {
            let (selected, _) = lock(&peer.state).active?;
            (self.relay_index(selected) == index).then_some(selected)
        });
        let standby =
            (0..self.shared.relays.len()).find(|slot| self.shared.primary(*slot) == Some(index));
        active
            .and_then(|slot| self.carrier(slot))
            .or_else(|| self.carrier(index))
            .or_else(|| self.carrier(standby?))
    }

    /// Whether this pair already has both carrier links ready.
    pub fn warm_standby(&self, host: HostId) -> bool {
        let peers = read(&self.shared.peers);
        let Some(peer) = peers.get(&host) else {
            return false;
        };
        let state = lock(&peer.state);
        state
            .active
            .is_some_and(|(index, _)| state.tcp_link(index).is_some())
    }

    /// Data-path counters so far.
    #[must_use]
    pub fn stats(&self) -> Stats {
        let counters = &self.shared.counters;
        Stats {
            sent: counters.sent.load(Ordering::Relaxed),
            received: counters.received.load(Ordering::Relaxed),
            unlinked: counters.unlinked.load(Ordering::Relaxed),
            too_large: counters.too_large.load(Ordering::Relaxed),
            probes_sent: counters.probes_sent.load(Ordering::Relaxed),
            probes_answered: counters.probes_answered.load(Ordering::Relaxed),
            probe_answers: counters.probe_answers.load(Ordering::Relaxed),
            switches: counters.switches.load(Ordering::Relaxed),
            #[cfg(feature = "test-support")]
            inbound_datagrams: counters.inbound_datagrams.load(Ordering::Relaxed),
            #[cfg(feature = "test-support")]
            malformed_datagrams: counters.malformed_datagrams.load(Ordering::Relaxed),
            #[cfg(feature = "test-support")]
            unknown_links: counters.unknown_links.load(Ordering::Relaxed),
            #[cfg(feature = "test-support")]
            unknown_peers: counters.unknown_peers.load(Ordering::Relaxed),
            #[cfg(feature = "test-support")]
            injection_errors: counters.injection_errors.load(Ordering::Relaxed),
            #[cfg(feature = "test-support")]
            receive_errors: counters.receive_errors.load(Ordering::Relaxed),
        }
    }

    /// Whether any peer or shim registration remains for `peer`; available only to relay tests.
    #[cfg(feature = "test-support")]
    pub fn has_registered_peer_for_test(&self, peer: HostId) -> bool {
        read(&self.shared.peers).contains_key(&peer) || lock(&self.shims).contains_key(&peer)
    }

    /// Force a failed direct handshake proof for `peer` so its active direct address enters
    /// back-off; available only to relay tests.
    #[cfg(feature = "test-support")]
    pub fn fail_direct_proof_for_test(&self, peer: HostId) -> bool {
        let Some(shim) = read(&self.shared.peers).get(&peer).cloned() else {
            return false;
        };
        let mut state = lock(&shim.state);
        let Some(direct) = state.direct.as_mut() else {
            return false;
        };
        let token = direct.enter_direct();
        let _ = direct.finish_proof(token, false, self.shared.now());
        true
    }

    /// Whether `address` is currently backed off for `peer`; available only to relay tests.
    #[cfg(feature = "test-support")]
    pub fn is_direct_backed_off_for_test(&self, peer: HostId, address: SocketAddr) -> bool {
        let Some(shim) = read(&self.shared.peers).get(&peer).cloned() else {
            return false;
        };
        let state = lock(&shim.state);
        state
            .direct
            .as_ref()
            .is_some_and(|direct| direct.is_backed_off(address, self.shared.now()))
    }

    /// Stop every task and close every relay connection.
    pub async fn close(self) {
        self.shutdown(false).await;
    }

    /// Stop shared relay state even when a manager still holds another `Arc` to these paths.
    pub async fn shutdown(&self, restore_direct: bool) {
        let _serial = self.add_peer_lock.lock().await;
        self.stopped.store(true, Ordering::Release);
        for task in &self.drivers {
            task.abort();
        }
        for (_, task) in lock(&self.shims).drain() {
            task.abort();
        }
        let peers: Vec<_> = write(&self.shared.peers)
            .drain()
            .map(|(_, peer)| peer)
            .collect();
        for peer in peers {
            // Only the restore below writes to the engine for this registration from here on.
            peer.retire().await;
            if restore_direct {
                let generation = {
                    let mut state = lock(&peer.state);
                    state.active = None;
                    if let Some(direct) = state.direct.as_mut() {
                        let _ = direct.enter_direct();
                    }
                    advance_generation(&peer);
                    *lock(&peer.route_mtu_generation)
                };
                if !update_peer_route_mtu(&peer, generation, None).await {
                    tracing::warn!("Could not restore peer route after relay paths stopped");
                }
                let restore = peer.restore.clone();
                if !tokio::task::spawn_blocking(move || restore())
                    .await
                    .is_ok_and(|result| result.is_ok())
                {
                    tracing::warn!("Could not restore peer endpoint after relay paths stopped");
                }
            }
        }
        for slot in &self.shared.live {
            if let Some(live) = write(slot).take() {
                live.client.close();
            }
        }
        if let Some(quic) = &self.shared.quic {
            quic.endpoint
                .close(quinn::VarInt::from_u32(0), b"relay paths stopped");
            let _ = tokio::time::timeout(Duration::from_secs(1), quic.endpoint.wait_idle()).await;
        }
    }
}

impl Drop for RelayPaths {
    fn drop(&mut self) {
        for task in &self.drivers {
            task.abort();
        }
        for (_, task) in lock(&self.shims).drain() {
            task.abort();
        }
    }
}

/// The live connection of relay `index`, with no lock held afterwards.
fn live(shared: &Shared, index: usize) -> Option<Arc<Live>> {
    read(shared.live.get(index)?).clone()
}

/// React to list changes and completed handoffs. No slot is freed while a pair needs it.
async fn watch_slots(shared: Arc<Shared>) {
    let mut reported = 0;
    loop {
        shared.slot_changed.notified().await;
        let changed = reconcile_slots(&shared);
        let revision = shared.list_revision.load(Ordering::Acquire);
        if changed || revision != reported {
            reported = revision;
            if shared.events.send(Event::CarriersChanged).await.is_err() {
                return;
            }
        }
    }
}

/// Update slot targets while the pair states that protect their carriers are locked.
fn reconcile_slots(shared: &Shared) -> bool {
    let desired = read(&shared.desired);
    let peers = read(&shared.peers);
    let mut states: Vec<_> = peers.values().map(|peer| lock(&peer.state)).collect();
    let mut protected = [false; MAX_CONNECTED_RELAYS];
    for state in &states {
        if let Some((slot, _)) = state.active {
            protected[slot] = true;
        }
        if let Some(slot) = state.handoff_from {
            protected[slot] = true;
        }
    }
    let current: Vec<_> = shared
        .relays
        .iter()
        .map(|slot| slot.borrow().clone())
        .collect();
    let next = slots::reconcile(&current, &desired, &protected, shared.fallback.is_some());
    let standbys: Arc<[Option<usize>]> = next
        .iter()
        .map(|target| target.as_ref().and_then(|target| target.standby_for))
        .collect();
    for state in &mut states {
        state.standby_for = standbys.clone();
    }
    let mut changed = false;
    for ((slot, previous), target) in shared.relays.iter().zip(current).zip(next) {
        if previous != target {
            slot.send_replace(target);
            changed = true;
        }
    }
    changed
}

/// Keep the old link until the selected replacement forwards data.
fn carried(shared: &Shared, peer: &Peer, slot: usize) {
    if !peer.handing_off.load(Ordering::Acquire) {
        return;
    }
    let mut state = lock(&peer.state);
    if state.confirm_handoff(slot) {
        peer.handing_off.store(false, Ordering::Release);
        shared.slot_changed.notify_one();
    }
}

/// Advance the generation when relay state and the published data path select `expected`.
fn route_generation_for_live(shared: &Shared, peer: &Peer, expected: &Arc<Live>) -> Option<u64> {
    let state = lock(&peer.state);
    let (index, link_id) = state.active?;
    if index != expected.index
        || !live(shared, index).is_some_and(|current| Arc::ptr_eq(&current, expected))
    {
        return None;
    }
    if !read(&peer.active)
        .as_ref()
        .is_some_and(|(current, current_id)| {
            *current_id == link_id && Arc::ptr_eq(current, expected)
        })
    {
        return None;
    }
    let mut generation = lock(&peer.route_mtu_generation);
    *generation = generation.wrapping_add(1);
    Some(*generation)
}

/// Publish a relay path change without stalling forwarding for a slow listener.
fn emit(shared: &Shared, event: Event) {
    let _ = shared.events.try_send(event);
}

/// Kernel ciphertext for one peer, out through its active link.
async fn outbound(shared: Arc<Shared>, peer: Arc<Peer>) {
    loop {
        if peer.socket.readable().await.is_err() {
            return;
        }
        let mut buffer = BytesMut::with_capacity(wire::HEADER + PACKET);
        buffer.put_u32(0);
        // Read readiness can go stale, and a refused send can surface on this receive.
        if peer.socket.try_recv(&mut buffer).is_err() {
            continue;
        }
        let Some((live, id)) = read(&peer.active)
            .clone()
            .or_else(|| standby_link(&shared, &peer))
        else {
            shared.counters.unlinked.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        buffer[..wire::HEADER].copy_from_slice(&id.0.to_be_bytes());
        // Whether this packet is data worth a probe round, decided before the buffer is sent.
        let carries_data = direct_probe::is_traffic(&buffer[wire::HEADER..]);
        match live.client.send_datagram(buffer.freeze()) {
            Ok(()) => {
                shared.counters.sent.fetch_add(1, Ordering::Relaxed);
                // Only the pair's data starts a round: an idle pair's engine keepalives, which
                // also pass here, must not wake the probes (D81).
                if carries_data {
                    carried(&shared, &peer, live.index);
                    live.note_traffic(shared.now());
                    probe_round(&shared, &peer);
                }
            }
            Err(quinn::SendDatagramError::TooLarge) => {
                shared.counters.too_large.fetch_add(1, Ordering::Relaxed);
                if !peer.refreshing_route_mtu.swap(true, Ordering::AcqRel) {
                    if let Some(generation) = route_generation_for_live(&shared, &peer, &live) {
                        let refresh = peer.clone();
                        let mtu =
                            crate::mesh_mtu::for_relay_datagram(live.client.max_datagram_size());
                        tokio::spawn(async move {
                            if !update_peer_route_mtu(&refresh, generation, Some(mtu)).await {
                                tracing::warn!(
                                    relay_mtu = mtu,
                                    "Could not refresh peer route after an oversized relay datagram"
                                );
                            }
                            refresh.refreshing_route_mtu.store(false, Ordering::Release);
                        });
                    } else {
                        peer.refreshing_route_mtu.store(false, Ordering::Release);
                    }
                }
            }
            Err(_) => {
                shared.counters.unlinked.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// A pair on the direct path still hears from a peer that has moved to a relay: its relayed
/// packets reach the engine, which then answers to the shim. Such an answer goes out on the best
/// standby link, as the peer accepts packets on every link, instead of being dropped until the
/// two ends agree again.
fn standby_link(shared: &Shared, peer: &Peer) -> Option<(Arc<Live>, LinkId)> {
    let state = lock(&peer.state);
    if !state.on_direct() {
        return None;
    }
    let (index, id) = state.best_link()?;
    live(shared, index).map(|live| (live, id))
}

/// Relayed ciphertext from one relay connection, into the kernel.
async fn inbound(shared: Arc<Shared>, live: Arc<Live>) {
    loop {
        let Ok(datagram) = live.client.read_datagram().await else {
            #[cfg(feature = "test-support")]
            shared
                .counters
                .receive_errors
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        carry::note_arrival(&shared, &live);
        #[cfg(feature = "test-support")]
        shared
            .counters
            .inbound_datagrams
            .fetch_add(1, Ordering::Relaxed);
        let Some((id, payload)) = wire::split(&datagram) else {
            #[cfg(feature = "test-support")]
            shared
                .counters
                .malformed_datagrams
                .fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Some(host) = read(&live.links).get(&id).copied() else {
            #[cfg(feature = "test-support")]
            shared
                .counters
                .unknown_links
                .fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Some(peer) = read(&shared.peers).get(&host).cloned() else {
            #[cfg(feature = "test-support")]
            shared
                .counters
                .unknown_peers
                .fetch_add(1, Ordering::Relaxed);
            continue;
        };
        // Any datagram for this pair proves the link still delivers, probes included.
        let now = shared.now();
        peer.record_received(live.index, now);
        live.note_traffic(now);
        if let Some((kind, token)) = parse_probe(payload) {
            if kind == PING {
                // Answer on the same link, so the round trip is this relay's both ways.
                if live
                    .client
                    .send_datagram(probe_frame(id, PONG, token))
                    .is_ok()
                {
                    shared
                        .counters
                        .probes_answered
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else if kind == PONG {
                answered(&shared, &peer, live.index, id, token);
            } else if let Some(primary) = shared.primary(live.index) {
                promote_tcp(&shared, &peer, primary, StandbySwitch::Peer(live.index, id));
            }
            continue;
        }
        // A full loopback buffer drops the packet, as a congested path would.
        if peer.socket.try_send(payload).is_ok() {
            shared.counters.received.fetch_add(1, Ordering::Relaxed);
            if direct_probe::is_traffic(payload) {
                carried(&shared, &peer, live.index);
            }
        } else {
            #[cfg(feature = "test-support")]
            shared
                .counters
                .injection_errors
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A start value for probe tokens that differs between runs; tokens need not be secret.
fn token_seed() -> u64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    since.as_secs().rotate_left(32)
        ^ u64::from(since.subsec_nanos())
        ^ u64::from(std::process::id())
}

/// One path-control frame: the link ID, the kind, three zero bytes and the token,
/// all big-endian. The relay forwards it like any other frame.
fn probe_frame(id: LinkId, kind: u8, token: u64) -> bytes::Bytes {
    let mut frame = BytesMut::with_capacity(wire::HEADER + PROBE_LEN);
    frame.put_u32(id.0);
    frame.put_u8(kind);
    frame.put_bytes(0, 3);
    frame.put_u64(token);
    frame.freeze()
}

/// The kind and token of a link probe payload (after the link id), or `None` for anything
/// else, which is `WireGuard` ciphertext for the engine to authenticate.
fn parse_probe(payload: &[u8]) -> Option<(u8, u64)> {
    let probe: &[u8; PROBE_LEN] = payload.try_into().ok()?;
    let kind = probe[0];
    (matches!(kind, PING | PONG | SWITCH_TO_STANDBY) && probe[1..4] == [0; 3]).then(|| {
        (
            kind,
            u64::from_be_bytes(probe[4..].try_into().unwrap_or_default()),
        )
    })
}

/// Whole milliseconds of a monotonic time, for the lock-free round gate.
fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// After one of `peer`'s packets went out: start a probe round if one is due and the pair has
/// a choice of links. This is the only place probes start, so an idle pair sends none.
///
/// Each linked relay gets one probe unless its previous one is still in flight and younger
/// than [`PROBE_LOST`]; an older one is recorded as a [`PROBE_LOST`] sample first, which may
/// move the pair off a link that stopped answering.
fn probe_round(shared: &Arc<Shared>, peer: &Arc<Peer>) {
    let now = shared.now();
    let now_ms = millis(now);
    if now_ms < peer.next_round_ms.load(Ordering::Relaxed) {
        return;
    }
    peer.next_round_ms.store(
        now_ms.saturating_add(millis(PROBE_INTERVAL)),
        Ordering::Relaxed,
    );
    let (probes, direct_ping, moved) = {
        let desired = read(&shared.desired);
        let mut state = lock(&peer.state);
        // A pair with a direct path has a choice from its first link; with no link at all it
        // still probes the direct path, to learn whether a relay could beat it.
        if state.direct.is_none() && state.links.iter().flatten().count() < 2 {
            return;
        }
        let fast = state
            .active
            .and_then(|(slot, _)| state.tcp_link(slot).map(|_| slot));
        // A pair on the TCP standby after a QUIC failure keeps probing at one round per
        // second, so the QUIC window refills within seconds and can win the pair back
        // (J1399 P1-3). Rounds still ride on traffic, so an idle pair stays silent (D81).
        let interval = if fast.is_some() || state.failed_quic.is_some() {
            PROBE_INTERVAL
        } else {
            state.round_interval(now)
        };
        peer.next_round_ms
            .store(now_ms.saturating_add(millis(interval)), Ordering::Relaxed);
        let mut probes = Vec::new();
        for index in 0..state.links.len() {
            let Some(id) = state.links[index] else {
                continue;
            };
            if let Some((_, sent)) = state.probing[index] {
                if now.saturating_sub(sent) < PROBE_LOST {
                    continue;
                }
                state.rtt[index].record(sent + PROBE_LOST, PROBE_LOST);
            }
            let token = shared.tokens.fetch_add(1, Ordering::Relaxed);
            state.probing[index] = Some((token, now));
            probes.push((index, id, token, fast == Some(index)));
        }
        let moving = state.handoff_from.is_some()
            || state
                .active
                .is_some_and(|(slot, _)| shared.retiring(slot, &desired));
        let moved = !moving && (state.first_measured(now) || state.choose(now));
        if moved {
            advance_generation(peer);
        }
        let targets = state.probe_targets(now);
        (probes, targets, moved)
    };
    let direct_ping: Vec<SocketAddr> = direct_ping
        .into_iter()
        .filter(|target| !is_own_address(*target, shared.wg_port))
        .collect();
    if let Some(direct_probes) = shared.probes.get() {
        for endpoint in direct_ping {
            let direct_probes = direct_probes.clone();
            let owner = ProbeOwner {
                host: peer.host.0,
                registration: peer.probe_registration,
            };
            tokio::spawn(async move {
                // A refused send is a lost sample in due course; nothing to do here.
                let _ = direct_probes.ping_for(endpoint, Some(owner)).await;
            });
        }
    }
    for (index, id, token, fast) in probes {
        let sent = live(shared, index).is_some_and(|live| {
            live.client
                .send_datagram(probe_frame(id, PING, token))
                .is_ok()
        });
        if sent {
            shared.counters.probes_sent.fetch_add(1, Ordering::Relaxed);
        }
        // A probe the active QUIC link could not even send is as unanswered as a lost one,
        // so its deadline is armed either way; otherwise `probing` would hold a probe that
        // nothing ever times out (J1399 nit).
        if fast {
            arm_standby_deadline(shared, peer, index, id, token);
        }
    }
    if moved {
        switched(shared, peer);
    }
}

/// Arm a one-shot deadline for the probe that is still in flight. Holding the state
/// lock across installation lets an immediate answer cancel it as well.
fn arm_standby_deadline(
    shared: &Arc<Shared>,
    peer: &Arc<Peer>,
    index: usize,
    id: LinkId,
    token: u64,
) {
    let mut state = lock(&peer.state);
    if state.links[index] != Some(id)
        || state.probing[index].is_none_or(|(pending, _)| pending != token)
    {
        return;
    }
    if let Some((_, timer)) = state.standby_deadline.take() {
        timer.abort();
    }
    let shared = Arc::downgrade(shared);
    let peer = Arc::downgrade(peer);
    let task = tokio::spawn(async move {
        // sleep: one in-flight probe's deadline, cancelled by its answer.
        tokio::time::sleep(STANDBY_PROBE_TIMEOUT).await;
        if let (Some(shared), Some(peer)) = (shared.upgrade(), peer.upgrade()) {
            promote_tcp(&shared, &peer, index, StandbySwitch::Missed(id, token));
        }
    });
    state.standby_deadline = Some((index, task.abort_handle()));
}

/// Evidence that the currently selected QUIC link should yield to its linked TCP sibling.
#[derive(Clone, Copy)]
enum StandbySwitch {
    /// The QUIC link ID and token of an unanswered local probe.
    Missed(LinkId, u64),
    /// The TCP slot and link ID on which the peer sent its switch marker.
    Peer(usize, LinkId),
}

/// Publish the standby on the first missed probe or a marker from the peer. Ordinary TCP
/// packets can be in flight during QUIC setup, so they do not imply a switch.
fn promote_tcp(shared: &Arc<Shared>, peer: &Arc<Peer>, primary: usize, reason: StandbySwitch) {
    let standby = {
        let mut state = lock(&peer.state);
        let Some(standby) = state.tcp_link(primary) else {
            return;
        };
        let current = match reason {
            StandbySwitch::Missed(id, token) => {
                match state.standby_deadline_fired(primary, id, token, peer.last_received(primary))
                {
                    DeadlineVerdict::Switch => true,
                    DeadlineVerdict::Stale => false,
                    DeadlineVerdict::Spared => {
                        // Probe again with the next packet the pair sends.
                        peer.next_round_ms.store(0, Ordering::Relaxed);
                        return;
                    }
                }
            }
            StandbySwitch::Peer(slot, id) => standby == (slot, id),
        };
        if !current || !state.use_tcp(primary, shared.now()) {
            return;
        }
        state.cancel_standby_deadline(primary);
        advance_generation(peer);
        standby
    };
    if let StandbySwitch::Missed(_, token) = reason
        && let Some(live) = live(shared, standby.0)
    {
        let _ = live
            .client
            .send_datagram(probe_frame(standby.1, SWITCH_TO_STANDBY, token));
    }
    switched(shared, peer);
}

/// An answer to one of this node's probes arrived on relay `index`'s link `id`: record the
/// round trip if it matches the outstanding probe there, then apply the path rule.
fn answered(shared: &Arc<Shared>, peer: &Arc<Peer>, index: usize, id: LinkId, token: u64) {
    let now = shared.now();
    let moved = {
        let desired = read(&shared.desired);
        let mut state = lock(&peer.state);
        let Some((expected, sent)) = state.probing[index] else {
            return;
        };
        if expected != token || state.links[index] != Some(id) {
            return;
        }
        state.probing[index] = None;
        state.cancel_standby_deadline(index);
        if let Some(spared) = state.spared.get_mut(index) {
            *spared = 0;
        }
        state.rtt[index].record(now, now.saturating_sub(sent));
        shared
            .counters
            .probe_answers
            .fetch_add(1, Ordering::Relaxed);
        let retiring = state
            .active
            .filter(|(slot, _)| shared.retiring(*slot, &desired));
        let candidate = shared
            .target(index)
            .is_some_and(|target| slots::allowed(&target, &desired));
        let moved = if state.handoff_from.is_some() {
            false
        } else if let Some((previous, _)) = retiring {
            if candidate && previous != index {
                state.handoff_from = Some(previous);
                peer.handing_off.store(true, Ordering::Release);
                state.active = Some((index, id));
                state.selector.install(Some(Path::Relay(index)), now);
                true
            } else {
                false
            }
        } else {
            state.first_measured(now) || state.choose(now)
        };
        if moved {
            advance_generation(peer);
        }
        moved
    };
    if moved {
        switched(shared, peer);
    }
}

/// Start probe rounds when inbound traffic says one is due, then ask for the next.
///
/// Sleeps on [`DirectProbes::round_due`], which only the receive task wakes, so a node with no
/// inbound traffic has no timer here (D81). Each round covers every pair with a direct path;
/// a pair that is not due yet declines (`next_round_ms`), and the next wake is asked for at
/// the earliest due time.
async fn direct_rounds(shared: Arc<Shared>, probes: DirectProbes) {
    loop {
        probes.round_due().await;
        let peers: Vec<Arc<Peer>> = read(&shared.peers)
            .values()
            .filter(|peer| lock(&peer.state).direct.is_some())
            .cloned()
            .collect();
        for peer in &peers {
            probe_round(&shared, peer);
        }
        let now_ms = millis(shared.now());
        let earliest = peers
            .iter()
            .map(|peer| peer.next_round_ms.load(Ordering::Relaxed))
            .min();
        if let Some(due) = earliest {
            probes.want_round_in(Duration::from_millis(due.saturating_sub(now_ms)));
        }
    }
}

/// Turn finished direct probes into samples, and time out the ones that never come back.
///
/// The only timer is the loss timeout of a probe that is in flight; with none in flight the
/// task waits for the next ping or answer and costs nothing.
async fn direct_answers(
    shared: Arc<Shared>,
    probes: DirectProbes,
    answers: Arc<tokio::sync::Mutex<mpsc::Receiver<Answer>>>,
) {
    let mut answers = answers.lock().await;
    loop {
        let answer = if let Some(delay) = probes.expire() {
            tokio::select! {
                answer = answers.recv() => answer,
                () = tokio::time::sleep(delay) => continue,
                () = probes.pinged() => continue,
            }
        } else {
            tokio::select! {
                answer = answers.recv() => answer,
                () = probes.pinged() => continue,
            }
        };
        let Some(answer) = answer else {
            return;
        };
        apply_direct(&shared, &answer);
        while let Ok(more) = answers.try_recv() {
            apply_direct(&shared, &more);
        }
    }
}

/// Record one finished direct probe for the pair it belongs to, apply the path rule, and
/// consider standby relays.
fn apply_direct(shared: &Arc<Shared>, answer: &Answer) {
    let Some(owner) = answer.owner else {
        return;
    };
    let Some(peer) = read(&shared.peers)
        .get(&HostId(owner.host))
        .filter(|peer| peer.probe_registration == owner.registration)
        .cloned()
    else {
        return;
    };
    let now = shared.now();
    let moved = {
        let desired = read(&shared.desired);
        let mut state = lock(&peer.state);
        if !state.heard_from(now, answer.endpoint, answer.lost) {
            return;
        }
        state.record_direct(now, answer.rtt, answer.lost);
        // A sample that breaks the steady picture reopens the decision at the fast rate
        // now, not at the end of the steady interval that was set before it arrived.
        let interval = state.round_interval(now);
        if interval < STEADY_INTERVAL {
            let due = millis(now).saturating_add(millis(interval));
            if peer.next_round_ms.fetch_min(due, Ordering::Relaxed) > due
                && let Some(probes) = shared.probes.get()
            {
                probes.want_round_in(interval);
            }
        }
        let moving = state.handoff_from.is_some()
            || state
                .active
                .is_some_and(|(slot, _)| shared.retiring(slot, &desired));
        let moved = !moving && (state.first_measured(now) || state.choose(now));
        if moved {
            advance_generation(&peer);
        }
        moved
    };
    if moved {
        switched(shared, &peer);
    }
    consider_relays(shared, &peer);
}

/// A pair on the direct path asks its relays for standby links only when one could win: some
/// live relay's own round trip, which its QUIC connection measures without any probe, plus the
/// margin is below the newest direct round trip. A relay path is at least as long as this node's leg to
/// the relay, so when even that leg is not clearly faster the direct path cannot lose and
/// requesting links would cost relay state for nothing. Asked once; the links then stay.
fn consider_relays(shared: &Arc<Shared>, peer: &Arc<Peer>) {
    let worthwhile = {
        let mut state = lock(&peer.state);
        if !state.on_direct() || state.want_relay {
            return;
        }
        // The newest sample, not the median: one slow answer is enough to prepare standby links
        // (cheap, and kept), so the sustained windows can fill while the median catches up.
        let Some(newest) = state
            .direct
            .as_ref()
            .and_then(|direct| direct.samples().newest())
        else {
            return;
        };
        let leg = (0..shared.relays.len())
            .filter_map(|index| live(shared, index))
            .filter_map(|live| live.client.rtt())
            .min();
        let worthwhile = leg.is_some_and(|leg| leg + band(newest) < newest);
        state.want_relay |= worthwhile;
        worthwhile
    };
    if worthwhile {
        let shared = shared.clone();
        let peer = peer.clone();
        tokio::spawn(async move { request_everywhere(&shared, &peer).await });
    }
}

/// Invalidate route writes for the previously selected path. The caller holds `peer.state`,
/// which keeps the lock order of [`settle`]: state, then generation.
fn advance_generation(peer: &Peer) {
    let mut generation = lock(&peer.route_mtu_generation);
    *generation = generation.wrapping_add(1);
}

/// The path rule moved `peer` to a faster link: count it and publish the move. Both links
/// are live and the session is up, so the endpoint and handshake stay as they are.
fn switched(shared: &Arc<Shared>, peer: &Arc<Peer>) {
    shared.counters.switches.fetch_add(1, Ordering::Relaxed);
    let shared = shared.clone();
    let peer = peer.clone();
    tokio::spawn(async move { publish(&shared, &peer, false).await });
}

/// Ask every live relay where this peer has no link and no request yet.
async fn request_everywhere(shared: &Arc<Shared>, peer: &Arc<Peer>) {
    {
        let state = lock(&peer.state);
        if state.retired || state.on_direct() && !state.want_relay {
            return;
        }
    }
    for index in 0..shared.relays.len() {
        let Some(connection) = live(shared, index) else {
            continue;
        };
        let should_request = {
            let mut state = lock(&peer.state);
            // Every relay, not only while unlinked: a second link is the pair's ready
            // alternative, both for a failover and for a measured move.
            let send = !state.retired && state.links[index].is_none() && !state.requested[index];
            if send {
                state.requested[index] = true;
            }
            send
        };
        if !should_request {
            continue;
        }
        let sent = if let Some(token) = shared.secret.token(&peer.key, &connection.target.spec.name)
        {
            write(&connection.requested).insert(token, peer.host);
            connection.client.link(token).await.is_ok()
        } else {
            false
        };
        if !sent && live(shared, index).is_some_and(|current| Arc::ptr_eq(&connection, &current)) {
            let mut state = lock(&peer.state);
            if state.links[index].is_none() {
                state.requested[index] = false;
            }
        }
    }
}

/// Apply a link change: keep the active link while it lasts, otherwise take the best
/// remaining one ([`PeerState::best_link`]), publish any change, and ask the live relays
/// for the links still missing. Nothing is withdrawn: every link is a ready alternative.
///
/// Until any link of the pair is measured, the lowest-indexed link wins, as in the fixed
/// order before #201: links that come up together during setup then land both ends on the
/// same relay whatever order their notices arrive in. Once samples exist, only a lost link
/// or the measured rule moves the pair.
async fn settle(shared: &Arc<Shared>, peer: &Arc<Peer>) {
    let changed = {
        let desired = read(&shared.desired);
        let mut state = lock(&peer.state);
        if state.retired {
            return;
        }
        let kept = state
            .active
            .filter(|&(index, id)| state.links[index] == Some(id) && state.eligible(index))
            .filter(|(index, _)| state.measured() || shared.retiring(*index, &desired));
        // On the direct path the relay links are standby: they carry nothing.
        let active = if state.on_direct() {
            None
        } else {
            kept.or_else(|| {
                let previous = state.handoff_from?;
                state.links[previous].map(|id| (previous, id))
            })
            .or_else(|| state.best_link())
        };
        if state
            .handoff_from
            .is_some_and(|previous| active.is_none_or(|(slot, _)| slot == previous))
        {
            state.handoff_from = None;
            peer.handing_off.store(false, Ordering::Release);
            shared.slot_changed.notify_one();
        }
        let changed = state.active != active;
        if changed {
            // Route writers hold this lock through the install, so a path change either waits
            // for an older write or advances first and makes that queued result stale.
            advance_generation(peer);
            let path = active.map(|(index, _)| Path::Relay(index));
            if state.measured() {
                state.selector.install(path, shared.now());
            } else {
                // Setup on unmeasured links: no dwell, and the first measured choice is due.
                state.selector.start(path);
                state.decided = false;
            }
        }
        state.active = active;
        changed
    };
    if changed {
        publish(shared, peer, true).await;
    }
    request_everywhere(shared, peer).await;
}

/// Make the data path follow `state.active`: route budget, `active`, the session start on a
/// first link, and an [`Event::Active`]. Publications of one peer run one at a time and each
/// reads the latest state, so a failover and a measured move racing each other still leave
/// the data path on whatever `state.active` says last.
///
/// `prepare` asks for the endpoint and session preparation of [`EndpointUpdater`] on any
/// change to a linked path (link changes, as before); a measured move passes `false` and
/// prepares only if the pair had no published link.
async fn publish(shared: &Arc<Shared>, peer: &Arc<Peer>, prepare: bool) {
    let mut turn = peer.publishing.lock().await;
    if turn.retired {
        return;
    }
    let (active, route_mtu_generation, proof_token) = {
        let state = lock(&peer.state);
        (
            state.active,
            *lock(&peer.route_mtu_generation),
            state
                .direct
                .as_ref()
                .and_then(PairDirectState::current_proof_token),
        )
    };
    let installed = active.and_then(|(index, id)| live(shared, index).map(|live| (live, id)));
    let linked = installed.is_some();
    let unchanged = match (read(&peer.active).as_ref(), installed.as_ref()) {
        (Some((current, current_id)), Some((next, next_id))) => {
            Arc::ptr_eq(current, next) && current_id == next_id
        }
        (None, None) => turn.direct == proof_token,
        _ => false,
    };
    let retry_preparation = linked && prepare && !peer.relay_ready.load(Ordering::Acquire);
    if unchanged && !retry_preparation {
        return;
    }
    turn.direct = proof_token;
    // Each publication replaces the path the last proof was about.
    peer.end_proof();
    let was_linked = read(&peer.active).is_some();
    let prepare_relay = linked && (prepare || !was_linked);
    if !linked || prepare_relay {
        peer.relay_ready.store(false, Ordering::Release);
    }
    if !linked || prepare_relay {
        turn.relay_start = turn.relay_start.wrapping_add(1);
    }
    let previous_mtu = read(&peer.active)
        .as_ref()
        .map(|(live, _)| crate::mesh_mtu::for_relay_datagram(live.client.max_datagram_size()));
    let route_mtu = installed
        .as_ref()
        .map(|(live, _)| crate::mesh_mtu::for_relay_datagram(live.client.max_datagram_size()));
    let mut fallback_to_relay = false;
    match (previous_mtu, route_mtu) {
        (Some(previous), Some(next)) => {
            // The smaller budget is safe on both connections while the data path switches.
            let transition = previous.min(next);
            if !update_peer_route_mtu(peer, route_mtu_generation, Some(transition)).await {
                tracing::warn!(
                    relay_mtu = transition,
                    "Could not install relay transition route MTU"
                );
            }
            write(&peer.active).clone_from(&installed);
            if next != transition
                && !update_peer_route_mtu(peer, route_mtu_generation, Some(next)).await
            {
                tracing::warn!(
                    relay_mtu = next,
                    "Could not refresh peer route for relay path change"
                );
            }
        }
        (None, Some(next)) => {
            if !update_peer_route_mtu(peer, route_mtu_generation, Some(next)).await {
                tracing::warn!(
                    relay_mtu = next,
                    "Could not refresh peer route for relay path change"
                );
            }
            write(&peer.active).clone_from(&installed);
        }
        (_, None) => {
            // Stop sending through a lost relay before restoring the direct-path budget.
            *write(&peer.active) = None;
            if !update_peer_route_mtu(peer, route_mtu_generation, None).await {
                tracing::warn!("Could not refresh peer route for direct-path fallback");
            }
            // A pair the rule moved to the direct path sends to the chosen direct address
            // again and proves the move with a handshake where the data plane supports it.
            if let Some(token) = proof_token {
                let use_direct = lock(&peer.use_direct)
                    .iter()
                    .find(|(address, _)| *address == token.address)
                    .map(|(_, use_direct)| use_direct.clone());
                let failed = if let Some(use_direct) = use_direct {
                    match peer.engine_write(move || use_direct()).await {
                        Some(Ok(Some(proof))) => {
                            await_proof(shared, peer, token, proof);
                            false
                        }
                        // This data plane proves no moves: the path rule alone decides.
                        Some(Ok(None)) => {
                            let _ =
                                lock(&peer.state).finish_direct_proof(token, true, shared.now());
                            false
                        }
                        _ => {
                            tracing::warn!(
                                "Could not move the engine endpoint back to the direct path"
                            );
                            true
                        }
                    }
                } else {
                    true
                };
                if failed {
                    let outcome = lock(&peer.state).finish_direct_proof(token, false, shared.now());
                    if matches!(outcome, ProofOutcome::Rejected { left_direct: true }) {
                        fallback_to_relay = true;
                    }
                }
            }
        }
    }
    // Prepare the endpoint only after the relay is active. Existing sessions are
    // retained with an endpoint-only update; incomplete handshakes are reset on
    // both ends, which then start the replacement session after settling.
    if prepare_relay {
        let shared = shared.clone();
        let peer = peer.clone();
        let prepare_handshake = peer.prepare_handshake.clone();
        let handshake_starter = peer.handshake_starter.clone();
        let initiates = peer.both_start || shared.local < peer.key;
        let fresh = carry::recently_changed(&shared);
        let generation = turn.relay_start;
        tokio::spawn(async move {
            let turn = peer.publishing.lock().await;
            if turn.relay_start != generation || peer.current_relay().is_none() {
                return;
            }
            let prepared = matches!(
                peer.engine_write(move || prepare_handshake()).await,
                Some(Ok(()))
            );
            if !prepared {
                return;
            }
            if let Some((live, _)) = peer.current_relay() {
                peer.relay_ready.store(true, Ordering::Release);
                emit(
                    &shared,
                    Event::Active {
                        peer: peer.host,
                        relay: Some(live.index),
                    },
                );
            }
            if !initiates {
                return;
            }
            drop(turn);
            tokio::time::sleep(SETTLE).await;
            let turn = peer.publishing.lock().await;
            if turn.relay_start == generation
                && let Some((live, _)) = peer.current_relay()
            {
                // A link formed within 30 s of a network change (including on a replaced
                // relay connection) sends a fresh handshake even over a live session
                // (J1487-3, W1), bounded through the shared per-slot carry budget
                // (1/s, 128 pairs per turn, cursor rotation) so flapping with many peers
                // cannot burst (J1551 P1).
                if fresh || carry::recently_changed(&shared) {
                    carry::request_link_rehandshake(&shared, live.index, peer.host);
                } else {
                    let _ = peer.engine_write(move || handshake_starter()).await;
                }
            }
        });
    }
    emit(
        shared,
        Event::Active {
            peer: peer.host,
            relay: active.map(|(index, _)| index),
        },
    );
    drop(turn);
    if fallback_to_relay {
        Box::pin(settle(shared, peer)).await;
    }
}

/// Reset direct recovery before waking the relay drivers and carry watcher (#580). A pair whose
/// direct move was not proven yet goes back to its relay links; see
/// [`PairDirectState::network_changed`].
fn apply_network_change(shared: &Arc<Shared>, woke: bool) {
    let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
    let mut unproven = Vec::new();
    for peer in &peers {
        if lock(&peer.state).network_changed() {
            peer.end_proof();
            unproven.push(peer.clone());
        }
        peer.next_round_ms.store(0, Ordering::Relaxed);
    }
    if let Some(probes) = shared.probes.get() {
        probes.want_round_in(Duration::ZERO);
    }
    shared.network.send_modify(|network| {
        network.changes = network.changes.saturating_add(1);
        if woke {
            network.wakes = network.wakes.saturating_add(1);
        }
        network.at = Some(Instant::now());
    });
    // After the notice, so the relay start on the new network is a fresh one.
    for peer in unproven {
        let shared = shared.clone();
        tokio::spawn(async move { settle(&shared, &peer).await });
    }
}

/// Wait for the handshake over the direct path `peer` just moved to, and apply its
/// outcome through [`PairDirectState::finish_proof`] (#580, J1487-1). A stale proof
/// (older than a network change, return to relay, or newer move) is ignored; a failed
/// current proof backs off the address and settles the pair back onto a relay.
fn await_proof(shared: &Arc<Shared>, peer: &Arc<Peer>, token: ProofToken, proof: DirectProof) {
    let waiting = peer.clone();
    let (shared, peer) = (shared.clone(), peer.clone());
    // Held over the spawn, so the task cannot finish before its handle is stored.
    let mut slot = lock(&waiting.proof);
    let task = tokio::spawn(async move {
        let result = proof.await;
        // The result is taken: a publication that follows must not end this task mid-settle.
        {
            let mut slot = lock(&peer.proof);
            if slot
                .as_ref()
                .is_some_and(|task| task.id() == tokio::task::id())
            {
                slot.take();
            }
        }
        let outcome = match result {
            Some(succeeded) => {
                lock(&peer.state).finish_direct_proof(token, succeeded, shared.now())
            }
            None => lock(&peer.state).supersede_direct_proof(token),
        };
        match outcome {
            ProofOutcome::Proven => emit(
                &shared,
                Event::Active {
                    peer: peer.host,
                    relay: None,
                },
            ),
            ProofOutcome::Rejected { left_direct: true } => {
                tracing::warn!("A direct path answered probes but no handshake; back to the relay");
                settle(&shared, &peer).await;
            }
            ProofOutcome::Superseded { left_direct: true } => {
                settle(&shared, &peer).await;
            }
            _ => {}
        }
    });
    *slot = Some(task.abort_handle());
}

/// Install one peer's newly derived direct or relayed route budget on a blocking netlink worker.
async fn update_peer_route_mtu(peer: &Arc<Peer>, generation: u64, mtu: Option<u16>) -> bool {
    let updater = peer.route_mtu_updater.clone();
    let peer = peer.clone();
    tokio::task::spawn_blocking(move || {
        let current = lock(&peer.route_mtu_generation);
        if *current != generation {
            return Ok(());
        }
        // Keep the generation stable until the route write completes.
        updater(mtu)
    })
    .await
    .is_ok_and(|result| result.is_ok())
}

/// Refresh the route of every peer on this connection when its path MTU changed. It looks only
/// when [`Live::note_traffic`] asks, and holds no timer. A new link takes the limit of that
/// moment in `publish`, and an oversized send refreshes its own peer at once (`outbound`).
async fn watch_relay_mtu(shared: &Shared, live: &Arc<Live>) {
    let Session::Quic(client) = &live.client else {
        return pending().await;
    };
    let connection = client.connection();
    let mut tracker = RelayMtuTracker::default();
    loop {
        live.mtu_check.notified().await;
        #[cfg(test)]
        shared.carry.mtu_timer_ticks.fetch_add(1, Ordering::Relaxed);
        let Some(mtu) = tracker.update(connection.max_datagram_size()) else {
            continue;
        };
        let peers: Vec<_> = read(&shared.peers)
            .values()
            .filter_map(|peer| {
                route_generation_for_live(shared, peer, live)
                    .map(|generation| (peer.clone(), generation))
            })
            .collect();
        let mut updated = true;
        for (peer, generation) in peers {
            if !update_peer_route_mtu(&peer, generation, Some(mtu)).await {
                tracing::warn!(
                    relay_mtu = mtu,
                    "Could not refresh peer route for relay MTU change"
                );
                updated = false;
            }
        }
        if !updated {
            tracker.retry();
        }
    }
}

/// Keep one relay connected, apply its notices, and repair pairs when it goes.
async fn drive(shared: Arc<Shared>, index: usize) {
    let mut failures = 0_u32;
    let mut stale_replaces = 0_u32;
    let mut last_stale: Option<Instant> = None;
    let mut last_healthy = None;
    let mut udp_unreachable_until = None;
    let mut underlay = shared.underlay.clone();
    let mut changes = shared.network.subscribe();
    let mut target = shared.relays[index].subscribe();
    loop {
        let selected = target.borrow_and_update().clone();
        let Some(selected) = selected else {
            if target.changed().await.is_err() {
                return;
            }
            continue;
        };
        if let Some(underlay) = &mut underlay
            && (underlay.has_changed().is_err()
                || underlay.wait_for(|available| *available).await.is_err())
        {
            return;
        }
        let recently_healthy =
            last_healthy.is_some_and(|healthy: Instant| healthy.elapsed() < RECENT_HEALTH);
        let connect_deadline = if recently_healthy {
            CONNECT_RECENT
        } else {
            CONNECT
        };
        let try_udp = udp_unreachable_until.is_none_or(|until| Instant::now() >= until);
        let dialed = Dialed::now(&shared, index);
        let connection = tokio::select! {
            biased;
            Ok(()) = target.changed() => {
                failures = 0;
                continue;
            }
            () = underlay_changed(&mut underlay) => {
                failures = 0;
                stale_replaces = 0;
                last_stale = None;
                continue;
            }
            () = stale(&shared, index, &mut changes, dialed) => {
                // The new path may carry UDP again; retry soon while it comes up,
                // backing off if stale replacements repeat rapidly (J1551 P1).
                failures = 0;
                udp_unreachable_until = None;
                last_healthy = Some(Instant::now());
                stale_replaces = if last_stale.is_some_and(|at| at.elapsed() < STALE_WINDOW) {
                    stale_replaces.saturating_add(1)
                } else {
                    1
                };
                last_stale = Some(Instant::now());
                let wait = stale_backoff(stale_replaces);
                if !wait.is_zero() {
                    tokio::select! {
                        () = underlay_changed(&mut underlay) => {
                            stale_replaces = 0;
                            last_stale = None;
                        }
                        () = tokio::time::sleep(wait) => {}
                    }
                }
                continue;
            }
            connection = dial_target(&shared, &selected, connect_deadline, try_udp) => connection,
        };
        if let Some((client, notices, dialed_target)) = connection {
            if matches!(client, Session::Tcp(_)) && try_udp {
                udp_unreachable_until = Some(Instant::now() + RECENT_HEALTH);
            }
            let dialed = Dialed::for_target(&shared, Some(&dialed_target));
            let replaced = async {
                tokio::select! {
                    () = stale(&shared, index, &mut changes, dialed) => {}
                    _ = target.wait_for(|next| next.as_ref().is_none_or(|next| next.spec != selected.spec)) => {}
                }
            };
            if serve(
                &shared,
                index,
                client,
                notices,
                dialed_target,
                &mut underlay,
                replaced,
            )
            .await
            {
                udp_unreachable_until = None;
                stale_replaces = if last_stale.is_some_and(|at| at.elapsed() < STALE_WINDOW) {
                    stale_replaces.saturating_add(1)
                } else {
                    1
                };
                last_stale = Some(Instant::now());
                let wait = stale_backoff(stale_replaces);
                if !wait.is_zero() {
                    tokio::select! {
                        () = underlay_changed(&mut underlay) => {
                            stale_replaces = 0;
                            last_stale = None;
                        }
                        () = tokio::time::sleep(wait) => {}
                    }
                }
            } else {
                stale_replaces = 0;
                last_stale = None;
            }
            last_healthy = Some(Instant::now());
            failures = 0;
            continue;
        }
        failures = failures.saturating_add(1);
        let backoff = if underlay.is_some() {
            exponential_backoff(failures, MOBILE_BACKOFF_MAX)
        } else {
            retry_after(failures, recently_healthy, standby_live(&shared, index))
        };
        tokio::select! {
            Ok(()) = target.changed() => failures = 0,
            () = underlay_changed(&mut underlay) => failures = 0,
            // Any change may be the one that brought the network up.
            Ok(()) = changes.changed() => {
                failures = 0;
                udp_unreachable_until = None;
            }
            () = tokio::time::sleep(backoff) => {}
        }
    }
}

/// A retained carrier keeps its connection. On a later redial, try the newly listed
/// address for that same relay first, with the previous working address as fallback.
async fn dial_target(
    shared: &Shared,
    target: &slots::Target,
    deadline: Duration,
    try_udp: bool,
) -> Option<(Session, SessionNotices, slots::Target)> {
    let next = read(&shared.desired)
        .iter()
        .find(|entry| entry.name == target.spec.name)
        .and_then(|entry| entry.address)
        .filter(|address| {
            target
                .spec
                .address
                .is_some_and(|current| current != *address)
        });
    if let Some(address) = next {
        let mut preferred = target.clone();
        preferred.spec.address = Some(address);
        if let Some((session, notices)) = connect(shared, &preferred.spec, deadline, try_udp).await
        {
            return Some((session, notices, preferred));
        }
    }
    let (session, notices) = connect(shared, &target.spec, deadline, try_udp).await?;
    Some((session, notices, target.clone()))
}

/// Wake on an underlay change or when the provider retires. Desktop relays have no monitor.
async fn underlay_changed(underlay: &mut Option<watch::Receiver<bool>>) {
    if let Some(underlay) = underlay {
        let _ = underlay.changed().await;
    } else {
        pending::<()>().await;
    }
}

/// How long a relay slot waits after `failures` failed connection attempts in a row.
///
/// The wait doubles from [`BACKOFF`]. It is capped at [`BACKOFF_RECENT_MAX`] just after a
/// healthy session (fast failover), at [`BACKOFF_WITH_STANDBY_MAX`] while the slot's TCP
/// standby already carries its pairs, and at [`BACKOFF_MAX`] otherwise.
fn retry_after(failures: u32, recently_healthy: bool, standby_live: bool) -> Duration {
    let cap = if recently_healthy {
        BACKOFF_RECENT_MAX
    } else if standby_live {
        BACKOFF_WITH_STANDBY_MAX
    } else {
        BACKOFF_MAX
    };
    exponential_backoff(failures, cap)
}

/// Double the retry delay until the chosen transport's maximum wait.
fn exponential_backoff(failures: u32, cap: Duration) -> Duration {
    let exponent = failures.saturating_sub(1).min(8);
    (BACKOFF * 2_u32.pow(exponent)).min(cap)
}

/// Whether the TCP standby slot of QUIC slot `index` is connected.
fn standby_live(shared: &Shared, index: usize) -> bool {
    (0..shared.relays.len())
        .find(|slot| shared.primary(*slot) == Some(index))
        .is_some_and(|slot| live(shared, slot).is_some())
}

/// Try the preferred UDP relay first, or go straight to HTTPS without a usable UDP endpoint.
async fn connect(
    shared: &Shared,
    spec: &RelaySpec,
    deadline: Duration,
    try_udp: bool,
) -> Option<(Session, SessionNotices)> {
    let fallback = shared.fallback.as_ref().filter(|_| spec.websocket);
    if try_udp
        && let Some(address) = spec.address
        && let Some(quic) = &shared.quic
        && let Ok(config) = (quic.config)()
    {
        let deadline = if fallback.is_some() {
            deadline.min(CONNECT_BEFORE_TCP)
        } else {
            deadline
        };
        if let Ok((client, notices)) =
            Client::connect(&quic.endpoint, config, address, &spec.name, deadline).await
        {
            return Some((
                Session::Quic(Box::new(client)),
                SessionNotices::Quic(notices),
            ));
        }
    }
    let fallback = fallback?;
    let credentials = (fallback.credentials)().ok()?;
    let (client, notices) =
        stream::Client::connect_with_signer(&fallback.open, credentials, &spec.name, CONNECT)
            .await
            .ok()?;
    Some((Session::Tcp(client), SessionNotices::Tcp(notices)))
}

/// Apply control notices until the stream ends or its underlay is replaced.
async fn receive_notices(shared: &Arc<Shared>, live: &Live, mut notices: SessionNotices) {
    let index = live.index;
    while let Some(notice) = notices.next().await {
        carry::note_arrival(shared, live);
        let (token, link) = match notice {
            Notice::Linked { token, id } => (token, Some(id)),
            Notice::Unlinked { token } => (token, None),
        };
        let host = read(&live.requested).get(&token).copied();
        let peer = host
            .and_then(|host| read(&shared.peers).get(&host).cloned())
            .filter(|peer| shared.secret.token(&peer.key, &live.target.spec.name) == Some(token));
        let Some(peer) = peer else {
            // A link for a peer this node no longer relays: withdraw it.
            if link.is_some() {
                let _ = live.client.unlink(token).await;
            }
            continue;
        };
        let host = peer.host;
        {
            let mut links = write(&live.links);
            links.retain(|_, linked| *linked != host);
            if let Some(id) = link {
                links.insert(id, host);
            }
        }
        {
            let mut state = lock(&peer.state);
            if state.retired {
                // Removed while this notice waited; its replacement asks for its own link.
                continue;
            }
            if link.is_none() {
                // A link we still held ended from the peer's side, so our
                // request stays pending at the relay. A link we already
                // dropped is the echo of our own withdrawal: nothing pending.
                state.requested[index] = state.links[index].is_some();
            }
            if state.links[index] != link {
                state.link_changed(index);
                state.links[index] = link;
                if link.is_some() {
                    // Use the new link on the next traffic-driven round.
                    peer.next_round_ms.store(0, Ordering::Relaxed);
                }
            }
        }
        settle(shared, &peer).await;
    }
}

/// Serve one relay connection until its control stream closes, watching path MTU changes too.
/// Returns whether it ended because `replaced` or an underlay change finished under it.
async fn serve(
    shared: &Arc<Shared>,
    index: usize,
    client: Session,
    notices: SessionNotices,
    target: slots::Target,
    underlay: &mut Option<watch::Receiver<bool>>,
    replaced: impl std::future::Future<Output = ()>,
) -> bool {
    let live = Arc::new(Live::new(index, client, target));
    *write(&shared.live[index]) = Some(live.clone());
    emit(shared, Event::RelayUp { relay: index });
    let reader = tokio::spawn(inbound(shared.clone(), live.clone()));
    let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
    for peer in &peers {
        request_everywhere(shared, peer).await;
    }
    let moved = tokio::select! {
        biased;
        () = underlay_changed(underlay) => true,
        () = replaced => true,
        () = receive_notices(shared, &live, notices) => false,
        // Never ends by itself. As part of this future it stops with the connection, also
        // when the driver itself is aborted.
        () = watch_relay_mtu(shared, &live) => false,
    };
    live.client.close();
    reader.abort();
    *write(&shared.live[index]) = None;
    shared.slot_changed.notify_one();
    carry::connection_ended(shared);
    emit(shared, Event::RelayDown { relay: index });
    let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
    for peer in &peers {
        {
            let mut state = lock(&peer.state);
            state.links[index] = None;
            state.requested[index] = false;
            state.link_changed(index);
        }
        // Settling also asks the remaining live relays for any link still missing.
        settle(shared, peer).await;
    }
    moved
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    //! The relay trigger, link probes, link choice and loopback socket. The full data path runs
    //! in the namespace proof and `examples/relay_echo.rs`.
    use super::{
        BACKOFF, BACKOFF_MAX, BACKOFF_RECENT_MAX, BACKOFF_WITH_STANDBY_MAX, DeadlineVerdict,
        LinkId, MAX_SPARED_PROBES, PING, PONG, PROBE_INTERVAL, PROBE_LEN, PROBE_LOST, PeerState,
        RelayMtuTracker, STANDBY_PROBE_TIMEOUT, SWITCH_TO_STANDBY, direct_failed, parse_probe,
        probe_frame, retry_after, wire,
    };
    use crate::peer_stats::Counters;
    use infraternal_mesh::path_choice::Path;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A packet on the old link cannot release the old carrier during a handoff.
    #[test]
    fn only_replacement_data_releases_the_previous_slot() {
        let mut pair = PeerState::new(2);
        pair.active = Some((1, LinkId(2)));
        pair.handoff_from = Some(0);
        assert!(!pair.confirm_handoff(0));
        assert_eq!(pair.handoff_from, Some(0));
        assert!(pair.confirm_handoff(1));
        assert_eq!(pair.handoff_from, None);
    }

    /// The shim accepts only its engine's datagrams, preserves the relay prefix, and injects
    /// a reply into the same engine socket.
    #[tokio::test]
    async fn shim_socket_keeps_the_engine_connected_in_both_directions() {
        use super::ShimSocket;
        use bytes::BytesMut;
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;

        let engine = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let shim = ShimSocket::bind(engine.local_addr().unwrap().port()).unwrap();
        let foreign = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = shim.local_addr().unwrap();
        foreign.send_to(b"foreign", addr).await.unwrap();
        engine.send_to(b"cipher", addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), shim.readable())
            .await
            .unwrap()
            .unwrap();
        let mut frame = BytesMut::with_capacity(32);
        frame.extend_from_slice(b"link");
        shim.try_recv(&mut frame).unwrap();
        assert_eq!(&frame[..], b"linkcipher");

        assert_eq!(shim.try_send(b"reply").unwrap(), 5);
        let mut reply = [0; 16];
        let (size, source) =
            tokio::time::timeout(Duration::from_secs(5), engine.recv_from(&mut reply))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(source, addr);
        assert_eq!(&reply[..size], b"reply");
    }

    /// A probe survives the relay's framing and is never confused with `WireGuard` ciphertext.
    #[test]
    fn link_probes_round_trip_and_never_match_wireguard_packets() {
        let frame = probe_frame(LinkId(7), PING, 0x0102_0304_0506_0708);
        assert_eq!(frame.len(), wire::HEADER + PROBE_LEN);
        let Some((id, payload)) = wire::split(&frame) else {
            panic!("a probe frame has a link id and a payload");
        };
        assert_eq!(id, LinkId(7));
        assert_eq!(parse_probe(payload), Some((PING, 0x0102_0304_0506_0708)));
        let answer = probe_frame(LinkId(7), PONG, 9);
        assert_eq!(
            wire::split(&answer).and_then(|(_, payload)| parse_probe(payload)),
            Some((PONG, 9))
        );
        let switched = probe_frame(LinkId(8), SWITCH_TO_STANDBY, 9);
        assert_eq!(
            wire::split(&switched).and_then(|(_, payload)| parse_probe(payload)),
            Some((SWITCH_TO_STANDBY, 9))
        );
        // WireGuard's four message types, a keepalive-sized data packet and a probe-length
        // data packet stay ciphertext.
        for kind in 1..=4_u8 {
            let mut packet = [0_u8; PROBE_LEN];
            packet[0] = kind;
            assert_eq!(parse_probe(&packet), None, "type {kind}");
        }
        assert_eq!(parse_probe(&[4, 0, 0, 0]), None);
        let mut nonzero = [0_u8; PROBE_LEN];
        nonzero[0] = PING;
        nonzero[2] = 1;
        assert_eq!(parse_probe(&nonzero), None, "reserved bytes must be zero");
        let mut long = [0_u8; PROBE_LEN + 1];
        long[0] = PING;
        assert_eq!(parse_probe(&long), None, "exact length only");
    }

    /// Old QUIC samples cannot undo a failover. A fresh sustained win can regain the pair.
    #[test]
    fn warm_failover_recovers_through_the_sustained_path_rule() {
        let mut state = PeerState::new(2);
        state.standby_for = [None, Some(0)].into();
        state.links = vec![Some(LinkId(1)), Some(LinkId(2))];
        state.active = Some((0, LinkId(1)));
        state.selector.start(Some(Path::Relay(0)));
        for second in 0..5 {
            state.rtt[0].record(Duration::from_secs(second), Duration::from_millis(20));
        }

        assert!(state.use_tcp(0, Duration::from_secs(5)));
        assert_eq!(state.active, Some((1, LinkId(2))));
        assert_eq!(state.best_link(), state.active);
        assert!(state.rtt[0].is_empty());

        for second in 6..15 {
            let now = Duration::from_secs(second);
            state.rtt[0].record(now, Duration::from_millis(20));
            state.rtt[1].record(now, Duration::from_millis(50));
            assert!(!state.choose(now));
        }
        assert!(state.choose(Duration::from_secs(15)));
        assert_eq!(state.active, Some((0, LinkId(1))));
    }

    /// A pair that failed over to its TCP standby with QUIC still linked: the active link is
    /// the standby, QUIC is marked failed and its samples are gone.
    fn failed_over_at(now: Duration) -> PeerState {
        let mut state = PeerState::new(2);
        state.standby_for = [None, Some(0)].into();
        state.links = vec![Some(LinkId(1)), Some(LinkId(2))];
        state.active = Some((0, LinkId(1)));
        state.selector.start(Some(Path::Relay(0)));
        assert!(state.use_tcp(0, now));
        assert_eq!(state.failed_quic, Some(0));
        state
    }

    /// One missed probe must not keep an equal-RTT pair on TCP for good (J1399 P1-3).
    ///
    /// The reviewer's reproducer showed 60 s of equal samples (34 ms QUIC, 35 ms TCP) without
    /// a failback on 42e033909. QUIC now wins its pair back once the dwell has passed and its
    /// window is sustained, and nothing moves before the dwell.
    #[test]
    fn quic_reclaims_its_tcp_standby_after_the_dwell_at_equal_rtt() {
        let mut state = failed_over_at(Duration::from_secs(5));
        let mut moved = None;
        for second in 6..=65 {
            let now = Duration::from_secs(second);
            state.rtt[0].record(now, Duration::from_millis(35));
            state.rtt[1].record(now, Duration::from_millis(34));
            if state.choose(now) {
                moved = Some(second);
                break;
            }
        }
        assert_eq!(
            moved,
            Some(15),
            "QUIC must reclaim once the 10 s dwell has passed"
        );
        assert_eq!(state.active, Some((0, LinkId(1))));
        assert_eq!(state.failed_quic, None);
        assert!(!state.eligible(1), "the standby is a standby again");
    }

    /// A QUIC link that is still broken (lost probes count as 2 s samples) never reclaims.
    #[test]
    fn a_still_broken_quic_link_does_not_reclaim() {
        let mut state = failed_over_at(Duration::from_secs(5));
        for second in 6..=65 {
            let now = Duration::from_secs(second);
            state.rtt[0].record(now, PROBE_LOST);
            state.rtt[1].record(now, Duration::from_millis(34));
            assert!(
                !state.choose(now),
                "a broken QUIC link reclaimed at second {second}"
            );
        }
        assert_eq!(state.active, Some((1, LinkId(2))));
    }

    /// A replaced QUIC link starts fresh: its failure mark is cleared, so the transport order
    /// applies again as soon as it links (J1399 P1-3).
    #[test]
    fn a_new_quic_link_clears_the_failure_mark() {
        let mut state = failed_over_at(Duration::from_secs(5));
        state.link_changed(0);
        state.links[0] = None;
        assert_eq!(state.failed_quic, None);
        assert_eq!(
            state.best_link(),
            Some((1, LinkId(2))),
            "TCP carries while QUIC is gone"
        );
        state.link_changed(0);
        state.links[0] = Some(LinkId(3));
        assert_eq!(
            state.best_link(),
            Some((0, LinkId(3))),
            "the new QUIC link is preferred"
        );
    }

    /// A pair carried by QUIC with its TCP standby linked, and a probe `token` on QUIC sent at
    /// `sent`.
    fn quic_with_standby_probing(token: u64, sent: Duration) -> PeerState {
        let mut state = PeerState::new(2);
        state.standby_for = [None, Some(0)].into();
        state.links = vec![Some(LinkId(1)), Some(LinkId(2))];
        state.active = Some((0, LinkId(1)));
        state.selector.start(Some(Path::Relay(0)));
        state.probing[0] = Some((token, sent));
        state
    }

    /// A probe missed while the link still delivers is spared, not a failover (owner,
    /// 2026-11-29, #580); after delivery stopped the same miss switches.
    #[test]
    fn a_missed_probe_counts_only_once_delivery_stopped() {
        let sent = Duration::from_millis(1_000);
        let mut busy = quic_with_standby_probing(7, sent);
        assert_eq!(
            busy.standby_deadline_fired(0, LinkId(1), 7, Some(Duration::from_millis(1_300))),
            DeadlineVerdict::Spared
        );
        assert_eq!(
            busy.probing[0], None,
            "the spared probe leaves no loss sample behind"
        );
        assert_eq!(busy.active, Some((0, LinkId(1))));
        let mut silent = quic_with_standby_probing(7, sent);
        assert_eq!(
            silent.standby_deadline_fired(0, LinkId(1), 7, Some(Duration::from_millis(900))),
            DeadlineVerdict::Switch
        );
        assert_eq!(
            silent.standby_deadline_fired(0, LinkId(1), 7, None),
            DeadlineVerdict::Switch
        );
        assert_eq!(
            silent.standby_deadline_fired(0, LinkId(1), 8, Some(Duration::from_millis(900))),
            DeadlineVerdict::Stale,
            "another probe's deadline"
        );
    }

    /// Drive one pair's probe cycle the way `probe_round` and the standby deadline do: a round
    /// at most every [`PROBE_INTERVAL`] while traffic flows, at once after a spared probe, and
    /// a [`STANDBY_PROBE_TIMEOUT`] deadline per probe. The link delivers until `cut` (forever
    /// for `None`); probes are answered 30 ms after sending unless listed in `dropped` or sent
    /// after the cut. Returns when the pair failed over, if it did before `until`.
    fn simulate_failover(
        cut: Option<Duration>,
        dropped: &[u64],
        until: Duration,
    ) -> Option<Duration> {
        let mut state = quic_with_standby_probing(0, Duration::ZERO);
        state.probing[0] = None;
        let mut next_round = Duration::ZERO;
        let mut token = 0;
        while next_round < until {
            let sent = next_round;
            token += 1;
            state.probing[0] = Some((token, sent));
            let answered = cut.is_none_or(|cut| sent + Duration::from_millis(30) < cut)
                && !dropped.contains(&token);
            if answered {
                // As `answered` does: the probe is settled and the spared count starts over.
                state.probing[0] = None;
                state.spared[0] = 0;
                next_round = sent + PROBE_INTERVAL;
                continue;
            }
            let fired = sent + STANDBY_PROBE_TIMEOUT;
            // Data keeps arriving every millisecond until the cut.
            let last = cut.map_or(fired, |cut| fired.min(cut));
            match state.standby_deadline_fired(0, LinkId(1), token, Some(last)) {
                DeadlineVerdict::Switch => {
                    assert!(state.use_tcp(0, fired));
                    return Some(fired);
                }
                DeadlineVerdict::Spared => next_round = fired,
                DeadlineVerdict::Stale => panic!("a current probe was stale"),
            }
        }
        None
    }

    /// One probe dropped under load (the data keeps flowing) never fails the pair over.
    #[test]
    fn one_probe_dropped_under_load_does_not_fail_over() {
        assert_eq!(
            simulate_failover(None, &[20], Duration::from_secs(60)),
            None
        );
        assert_eq!(
            simulate_failover(None, &[5, 6, 7, 40], Duration::from_secs(60)),
            None
        );
    }

    /// A real outage still fails over in under two seconds whatever the cut's phase within
    /// the probe cadence (D402 Q7).
    #[test]
    fn a_real_outage_still_fails_over_within_two_seconds() {
        for phase in 0..20_u64 {
            let cut = Duration::from_secs(10) + Duration::from_millis(phase * 50);
            let switched = simulate_failover(Some(cut), &[], Duration::from_secs(30))
                .unwrap_or_else(|| panic!("no failover for a cut at {cut:?}"));
            let took = switched.saturating_sub(cut);
            assert!(
                took < Duration::from_secs(2),
                "a cut at {cut:?} took {took:?}"
            );
        }
    }

    /// A failed-over pair that the measured rule moves to the direct path drops its QUIC
    /// failure mark, so its probe rounds return to the settled interval (J1419 P2-1).
    #[test]
    fn leaving_the_standby_for_direct_clears_the_quic_failure_mark() {
        let mut state = failed_over_at(Duration::from_secs(5))
            .with_direct("127.0.0.1:51820".parse().unwrap(), false);
        state.failed_quic = Some(0);
        let mut moved = None;
        for second in 6..=40 {
            let now = Duration::from_secs(second);
            // QUIC still loses every probe, so only the direct path can win.
            state.rtt[0].record(now, PROBE_LOST);
            state.rtt[1].record(now, Duration::from_millis(40));
            state.record_direct(now, Duration::from_millis(10), false);
            if state.choose(now) {
                moved = Some(second);
                break;
            }
        }
        assert!(moved.is_some(), "the much faster direct path never won");
        assert!(state.on_direct());
        assert_eq!(state.failed_quic, None);
    }

    /// When QUIC and the direct path are both ready once the dwell has passed, the pair goes
    /// straight to the direct path, without a QUIC stop and a second dwell (J1419 nit).
    #[test]
    fn a_ready_direct_path_wins_over_reclaiming_quic() {
        let mut state = failed_over_at(Duration::from_secs(5))
            .with_direct("127.0.0.1:51820".parse().unwrap(), false);
        let mut moved = None;
        for second in 6..=40 {
            let now = Duration::from_secs(second);
            state.rtt[0].record(now, Duration::from_millis(35));
            state.rtt[1].record(now, Duration::from_millis(35));
            state.record_direct(now, Duration::from_millis(36), false);
            if state.choose(now) {
                moved = Some(second);
                break;
            }
        }
        assert_eq!(moved, Some(15), "one move once the dwell has passed");
        assert!(
            state.on_direct(),
            "the pair must land on the direct path, not on QUIC"
        );
        assert_eq!(state.active, None);
    }

    /// A peer that keeps sending data but never answers a probe is spared only
    /// [`MAX_SPARED_PROBES`] times in a row; the next miss fails over. An answer resets the
    /// count (J1419 nit).
    #[test]
    fn spared_probes_are_capped_and_an_answer_resets_the_count() {
        let mut state = quic_with_standby_probing(1, Duration::ZERO);
        let mut verdicts = Vec::new();
        for token in 1..=u64::from(MAX_SPARED_PROBES) + 1 {
            let sent = Duration::from_millis(token * 700);
            state.probing[0] = Some((token, sent));
            let fired = sent + STANDBY_PROBE_TIMEOUT;
            verdicts.push(state.standby_deadline_fired(0, LinkId(1), token, Some(fired)));
        }
        let mut expected = vec![DeadlineVerdict::Spared; usize::from(MAX_SPARED_PROBES)];
        expected.push(DeadlineVerdict::Switch);
        assert_eq!(verdicts, expected);
        // A reset (as an answered probe does) spares the next miss again.
        state.spared[0] = 0;
        state.probing[0] = Some((9, Duration::from_secs(10)));
        assert_eq!(
            state.standby_deadline_fired(0, LinkId(1), 9, Some(Duration::from_millis(10_500))),
            DeadlineVerdict::Spared
        );
    }

    /// A QUIC slot whose TCP standby is up backs off to a minute, not five seconds, so a
    /// UDP-blocked node stops waking every few seconds (J1399 P2-2).
    #[test]
    fn quic_retries_back_off_further_while_the_standby_carries() {
        let waits: Vec<Duration> = (1..=12)
            .map(|failures| retry_after(failures, false, true))
            .collect();
        assert_eq!(waits[0], BACKOFF);
        assert_eq!(*waits.last().unwrap(), BACKOFF_WITH_STANDBY_MAX);
        assert!(waits.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(
            retry_after(12, false, false),
            BACKOFF_MAX,
            "no standby: the old cap"
        );
        assert_eq!(
            retry_after(12, true, true),
            BACKOFF_RECENT_MAX,
            "fast failover first"
        );
    }

    /// A pair with one relay link and a direct path, driven second by second as the probe
    /// rounds drive it: both paths get a sample with up to `jitter_percent` of noise, then the
    /// rule runs. Returns when the pair first moved (seconds from the start), how many times
    /// it moved in all, and whether it ended on the direct path.
    fn simulate(
        direct_ms: u64,
        relay_ms: u64,
        start_on_direct: bool,
        jitter_percent: u64,
        seconds: u64,
        seed: u64,
    ) -> (Option<u64>, u32, bool) {
        let endpoint = "127.0.0.1:9".parse().unwrap();
        let mut state = PeerState::new(1).with_direct(endpoint, start_on_direct);
        state.links = vec![Some(LinkId(1))];
        if !start_on_direct {
            state.active = Some((0, LinkId(1)));
            state.selector.start(Some(Path::Relay(0)));
        }
        let mut noise = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut jittered = |ms: u64| {
            noise ^= noise << 13;
            noise ^= noise >> 7;
            noise ^= noise << 17;
            let spread = 2 * jitter_percent + 1;
            let offset =
                i64::try_from(noise % spread).unwrap() - i64::try_from(jitter_percent).unwrap();
            let micros = i64::try_from(ms * 1_000).unwrap();
            Duration::from_micros(u64::try_from(micros + micros * offset / 100).unwrap())
        };
        let (mut first, mut moves) = (None, 0);
        for second in 1..=seconds {
            let at = Duration::from_secs(second);
            state.record_direct(at, jittered(direct_ms), false);
            state.rtt[0].record(at, jittered(relay_ms));
            if state.first_measured(at) || state.choose(at) {
                first.get_or_insert(second);
                moves += 1;
            }
        }
        (first, moves, state.on_direct())
    }

    /// A direct path 80 ms against a relay of 20 ms loses within one window of probes, and the
    /// reverse pair never moves; the same holds under 15 % jitter for 40 seeds each.
    #[test]
    fn a_slow_direct_path_loses_to_a_faster_relay_and_the_reverse_stays() {
        for seed in 1..=40 {
            let (first, moves, direct) = simulate(80, 20, true, 15, 600, seed);
            assert!(
                first.is_some_and(|at| at <= 6),
                "seed {seed}: moved at {first:?}"
            );
            assert_eq!(
                (moves, direct),
                (1, false),
                "seed {seed}: one move, to the relay"
            );
            let (first, moves, direct) = simulate(20, 80, true, 15, 600, seed);
            assert_eq!(
                (first, moves, direct),
                (None, 0, true),
                "seed {seed}: direct stays"
            );
            let (first, moves, direct) = simulate(80, 20, false, 15, 600, seed);
            assert_eq!(
                (first, moves, direct),
                (None, 0, false),
                "seed {seed}: relay stays"
            );
            let (first, moves, direct) = simulate(20, 80, false, 15, 600, seed);
            assert!(
                first.is_some_and(|at| at <= 6),
                "seed {seed}: moved at {first:?}"
            );
            assert_eq!(
                (moves, direct),
                (1, true),
                "seed {seed}: one move, to direct"
            );
        }
    }

    /// Direct wins inside the margin: a direct path a little slower than a relay keeps the
    /// pair (or takes it back), and a relay that is only a little faster rarely moves it. The
    /// path rule is allowed an occasional move on a lucky streak of samples (J1105 measured 0 to
    /// 2.4 moves an hour at 10 to 20 % jitter for two equal paths, and a relay that is really 10 %
    /// faster is a harder case), so this counts moves over 40 ten-minute runs instead of
    /// demanding none.
    #[test]
    fn direct_wins_inside_the_margin_and_nothing_flaps() {
        let (mut off_direct, mut back, mut ended_direct) = (0, 0, 0);
        for seed in 1..=40 {
            let (_, moves, _) = simulate(44, 40, true, 10, 600, seed);
            off_direct += moves;
            let (_, moves, direct) = simulate(44, 40, false, 10, 600, seed);
            back += moves;
            ended_direct += u32::from(direct);
        }
        // Measured: 9 moves in 40 runs (6.7 hours of 1 s samples), about 1.3 an hour, for a 10 %
        // faster relay under 10 % jitter on both paths; the bound leaves room for seed luck.
        assert!(
            off_direct <= 14,
            "{off_direct} moves off direct in 40 runs of 600 s"
        );
        // The rule wants every direct sample inside the margin to take a pair back, so a direct
        // path with jitter wider than the gap may stay on the relay for a whole run.
        assert!(
            ended_direct >= 30,
            "only {ended_direct} of 40 relayed pairs returned to direct"
        );
        // Measured: 49 moves in 40 runs, 40 at most to return plus about 9 flaps (1.3 an hour).
        assert!(
            back <= 40 + 14,
            "{back} moves in 40 runs that each need at most one to return"
        );
    }

    /// A peer that never answered is not slow: lost probes before the first answer are not
    /// samples, and the pair stays where it is.
    #[test]
    fn silence_before_the_first_answer_is_not_a_slow_path() {
        let endpoint = "127.0.0.1:9".parse().unwrap();
        let mut state = PeerState::new(1).with_direct(endpoint, true);
        state.links = vec![Some(LinkId(1))];
        for second in 1..=30 {
            let at = Duration::from_secs(second);
            state.record_direct(at, Duration::from_secs(2), true);
            state.rtt[0].record(at, Duration::from_millis(20));
            assert!(!state.choose(at), "second {second}");
        }
        assert!(state.on_direct());
        assert_eq!(
            state.round_interval(Duration::from_secs(30)),
            Duration::from_secs(5),
            "a silent peer is pinged at the steady rate"
        );
        // Once it has answered, losses count: a path that goes dark loses to the relay.
        let mut at = Duration::from_secs(31);
        state.record_direct(at, Duration::from_millis(30), false);
        let mut moved_at = None;
        for second in 32..=60 {
            at = Duration::from_secs(second);
            state.record_direct(at, Duration::from_secs(2), true);
            state.rtt[0].record(at, Duration::from_millis(20));
            if state.choose(at) {
                moved_at.get_or_insert(second);
            }
        }
        assert!(moved_at.is_some_and(|second| second <= 42), "{moved_at:?}");
        assert!(!state.on_direct());
    }

    /// A pair probes every second while a decision is open and every five seconds once all its
    /// windows are sustained and the newest direct sample sits near its median.
    #[test]
    fn probe_rounds_slow_down_only_when_everything_is_settled_and_steady() {
        let endpoint = "127.0.0.1:9".parse().unwrap();
        let mut state = PeerState::new(1).with_direct(endpoint, true);
        state.links = vec![Some(LinkId(1))];
        assert_eq!(
            state.round_interval(Duration::ZERO),
            Duration::from_secs(5),
            "an unanswered peer is pinged at the steady rate"
        );
        state.record_direct(Duration::ZERO, Duration::from_millis(30), false);
        assert_eq!(state.round_interval(Duration::ZERO), Duration::from_secs(1));
        for second in 1..=5 {
            let at = Duration::from_secs(second);
            state.record_direct(at, Duration::from_millis(30), false);
            state.rtt[0].record(at, Duration::from_millis(60));
        }
        let now = Duration::from_secs(5);
        assert_eq!(state.round_interval(now), Duration::from_secs(5));
        // One sample far from the median reopens the decision at the fast rate.
        state.record_direct(now, Duration::from_millis(90), false);
        assert_eq!(state.round_interval(now), Duration::from_secs(1));
    }

    /// Without a usable active link, the fastest measured link wins, then the lowest index.
    #[test]
    fn the_fallback_link_is_the_fastest_measured_then_the_lowest_index() {
        let mut state = PeerState::new(3);
        assert_eq!(state.best_link(), None);
        state.links = vec![None, Some(LinkId(5)), Some(LinkId(6))];
        assert_eq!(
            state.best_link(),
            Some((1, LinkId(5))),
            "unmeasured: list order"
        );
        state.rtt[2].record(Duration::from_secs(1), Duration::from_millis(30));
        assert_eq!(
            state.best_link(),
            Some((2, LinkId(6))),
            "measured beats unmeasured"
        );
        state.rtt[1].record(Duration::from_secs(1), Duration::from_millis(10));
        assert_eq!(state.best_link(), Some((1, LinkId(5))));
        state.link_changed(1);
        assert_eq!(
            state.best_link(),
            Some((2, LinkId(6))),
            "a changed link forgets its samples"
        );
    }

    /// The first complete probe round leaves a far default at once, and keeps an equal one.
    #[test]
    fn the_first_probe_round_leaves_a_far_default_at_once() {
        let at = Duration::from_millis(1_300);
        let mut state = PeerState::new(2);
        state.links = vec![Some(LinkId(1)), Some(LinkId(2))];
        state.active = Some((0, LinkId(1)));
        state.rtt[1].record(at, Duration::from_millis(30));
        assert!(!state.first_measured(at), "relay 0 has no sample yet");
        state.rtt[0].record(at, Duration::from_millis(300));
        assert!(state.first_measured(at));
        assert_eq!(state.active, Some((1, LinkId(2))));
        assert!(!state.first_measured(at), "only once");

        let mut equal = PeerState::new(2);
        equal.links = vec![Some(LinkId(1)), Some(LinkId(2))];
        equal.active = Some((0, LinkId(1)));
        equal.rtt[0].record(at, Duration::from_millis(41));
        equal.rtt[1].record(at, Duration::from_millis(39));
        assert!(!equal.first_measured(at));
        assert_eq!(
            equal.active,
            Some((0, LinkId(1))),
            "equal links keep the shared default"
        );
    }

    /// A sustained faster link takes over the active one; the rule itself is tested in
    /// `infraternal_mesh::path_choice`.
    #[test]
    fn a_sustained_faster_link_becomes_active() {
        let mut state = PeerState::new(2);
        state.links = vec![Some(LinkId(1)), Some(LinkId(2))];
        state.active = Some((0, LinkId(1)));
        state.selector.install(Some(Path::Relay(0)), Duration::ZERO);
        for second in 1..=5 {
            let at = Duration::from_secs(second);
            state.rtt[0].record(at, Duration::from_millis(300));
            state.rtt[1].record(at, Duration::from_millis(30));
            let moved = state.choose(at);
            assert_eq!(moved, second == 5, "second {second}");
        }
        assert_eq!(state.active, Some((1, LinkId(2))));
        assert_eq!(state.selector.current(), Some(Path::Relay(1)));
    }

    /// Build a wall-clock timestamp with subsecond precision for the grace-period tests.
    fn timestamp(seconds: u64, nanoseconds: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(seconds, nanoseconds)
    }

    /// A peer is a relay candidate when its endpoint has no newer handshake.
    #[test]
    fn a_pair_is_relayed_only_without_a_handshake_since_its_endpoint() {
        let since = 1_800_000_000;
        let installed_at = timestamp(since, 500_000_000);
        assert!(direct_failed(None, installed_at), "unknown peer");
        let never = Counters::default();
        assert!(direct_failed(Some(&never), installed_at));
        let stale = Counters {
            handshake_secs: since - 1,
            ..Counters::default()
        };
        assert!(
            direct_failed(Some(&stale), installed_at),
            "a handshake before the endpoint"
        );
        for fresh in [since + 1, since + 3] {
            let counters = Counters {
                handshake_secs: fresh,
                ..Counters::default()
            };
            assert!(!direct_failed(Some(&counters), installed_at));
        }
    }

    /// A live QUIC path change must produce a new route budget only when its limit changes.
    #[test]
    fn relay_route_budget_tracks_live_datagram_limit_changes() {
        let mut tracker = RelayMtuTracker::default();
        assert_eq!(tracker.update(Some(1434)), Some(1392));
        assert_eq!(tracker.update(Some(1434)), None);
        assert_eq!(tracker.update(Some(1214)), Some(1168));
        assert_eq!(tracker.update(Some(1434)), Some(1392));
    }

    /// An older handshake in the same second still fails the grace check.
    #[test]
    fn a_same_second_handshake_cannot_prove_it_followed_the_endpoint_update() {
        let since = 1_800_000_000;
        // The endpoint can be installed later in the same second than the
        // previous handshake. Compare the kernel's nanoseconds to the precise
        // install time rather than treating every equal second as ambiguous.
        let before_endpoint_in_same_second = Counters {
            handshake_secs: since,
            handshake_nanos: 100_000_000,
            ..Counters::default()
        };
        assert!(
            direct_failed(
                Some(&before_endpoint_in_same_second),
                timestamp(since, 500_000_000),
            ),
            "an ambiguous same-second handshake must not suppress relay fallback"
        );
    }

    /// A newer handshake in the same second passes the grace check.
    #[test]
    fn a_fresh_same_second_handshake_keeps_the_direct_path() {
        let since = 1_800_000_000;
        let after_endpoint_install = Counters {
            handshake_secs: since,
            handshake_nanos: 800_000_000,
            ..Counters::default()
        };
        assert!(
            !direct_failed(Some(&after_endpoint_install), timestamp(since, 200_000_000),),
            "a handshake later in the install second proves the direct path"
        );
    }

    /// A handshake at the exact installation time cannot prove the new path.
    #[test]
    fn a_handshake_equal_to_the_endpoint_install_time_is_not_fresh() {
        let installed_at = timestamp(1_800_000_000, 500_000_000);
        let counters = Counters {
            handshake_secs: 1_800_000_000,
            handshake_nanos: 500_000_000,
            ..Counters::default()
        };
        assert!(
            direct_failed(Some(&counters), installed_at),
            "equal timestamps do not establish ordering"
        );
    }
}

/// Regression tests for stale relay-MTU writes across direct-path fallback (#381).
#[cfg(all(test, feature = "test-support"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "relay_path_j375_tests.rs"]
mod review_j375_tests;

/// Relay path credential renewal stays independent from connection and shim tests.
#[cfg(all(test, feature = "test-support"))]
mod relay_identity_refresh_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use infraternal_plugin_relay::{
        relay::{Admission, Limits, Relay},
        testing::{Authority, Purpose},
        tls,
    };

    /// A reconnect after the relay closes asks the credential source for another client config.
    #[tokio::test]
    async fn relay_reconnect_reads_fresh_client_configuration() {
        let mut authority = Authority::new();
        let config = tls::client_config(authority.issue(Purpose::Host(HostId([4; 16])))).unwrap();
        let admission: Admission = Arc::new(|_| true);
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            authority.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            admission,
        )
        .unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let source_calls = calls.clone();
        let source = move || {
            source_calls.fetch_add(1, Ordering::Relaxed);
            Ok(config.clone())
        };
        let (events, _receiver) = mpsc::channel(16);
        let paths = RelayPaths::start_with_config_source(
            PairSecret::from_private(&[5; 32]).unwrap(),
            9,
            vec![RelaySpec {
                address: Some(relay.local_addr().unwrap()),
                websocket: false,
                name: "relay.example.org".into(),
            }],
            source,
            events,
        )
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while relay.stats().hosts != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the initial relay connection completes");
        relay.close().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while calls.load(Ordering::Relaxed) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("drive asks for fresh credentials before its reconnect");
        paths.shutdown(false).await;
    }

    /// Returning to the direct path invokes `EndpointUpdater::restorer` rather than
    /// `handshake_preparer`, and `release` clears `peer.active` so a pending settle task
    /// cannot fire `handshake_starter` against a closed shim.
    #[tokio::test]
    async fn use_direct_uses_restorer_and_release_clears_active() {
        struct CountingUpdater {
            preparer_calls: Arc<std::sync::atomic::AtomicUsize>,
            restorer_calls: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl EndpointUpdater for CountingUpdater {
            fn handshake_preparer(
                &self,
                _peer: &dataplane::Peer,
            ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
                let calls = self.preparer_calls.clone();
                Ok(Arc::new(move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            }
            fn handshake_starter(
                &self,
                _peer: &dataplane::Peer,
            ) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
                Ok(Arc::new(|| {}))
            }
            fn route_mtu_updater(&self, _peer: &dataplane::Peer) -> RouteMtuUpdater {
                Arc::new(|_| Ok(()))
            }
            fn restorer(
                &self,
                _peer: &dataplane::Peer,
            ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
                let calls = self.restorer_calls.clone();
                Ok(Arc::new(move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            }
        }

        let mut authority = Authority::new();
        let host = HostId([9; 16]);
        let credentials = authority.issue(Purpose::Host(host));
        let (events, _receiver) = mpsc::channel(16);
        let paths = RelayPaths::start(
            PairSecret::from_private(&[9; 32]).unwrap(),
            9,
            Vec::new(),
            credentials,
            events,
        )
        .unwrap();
        let preparer_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let restorer_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut updater = CountingUpdater {
            preparer_calls: preparer_calls.clone(),
            restorer_calls: restorer_calls.clone(),
        };
        let peer_cfg = dataplane::Peer {
            key: PairSecret::from_private(&[10; 32]).unwrap().public(),
            previous_key: None,
            previous_active: false,
            addresses: crate::policy::model::Addresses {
                ipv4: "10.254.0.9".parse().unwrap(),
                ipv6: "fd01::9".parse().unwrap(),
            },
            endpoint: Some("198.51.100.9:51820".parse().unwrap()),
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let _local = paths
            .relay_with_endpoint(&mut updater, host, &peer_cfg)
            .await
            .unwrap();
        let shim = read(&paths.shared.peers).get(&host).cloned().unwrap();

        // Calling use_direct must invoke restorer, never handshake_preparer.
        let use_direct = lock(&shim.use_direct)
            .first()
            .map(|(_, use_direct)| use_direct.clone())
            .expect("direct endpoint present");
        let _ = use_direct().unwrap();
        assert_eq!(restorer_calls.load(Ordering::SeqCst), 1);
        assert_eq!(preparer_calls.load(Ordering::SeqCst), 0);

        // release() must clear shim.active so an in-flight settle task sees None.
        let mut relay_authority = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            relay_authority.issue(Purpose::Relay("r.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let client_cfg =
            tls::client_config(relay_authority.issue(Purpose::Host(HostId([8; 16])))).unwrap();
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let (client, _notices) = infraternal_plugin_relay::client::Client::connect(
            &endpoint,
            client_cfg,
            relay.local_addr().unwrap(),
            "r.example.org",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let live = Arc::new(Live::new(
            0,
            Session::Quic(Box::new(client)),
            slots::Target {
                spec: RelaySpec {
                    address: Some(relay.local_addr().unwrap()),
                    websocket: false,
                    name: "r.example.org".into(),
                },
                standby_for: None,
            },
        ));
        *write(&shim.active) = Some((live, infraternal_plugin_relay::wire::LinkId(1)));
        paths.release(host).await;
        assert!(
            read(&shim.active).is_none(),
            "release must clear peer.active"
        );
        endpoint.close(0u32.into(), b"done");
        relay.close().await;
        paths.shutdown(false).await;
    }
}

#[cfg(all(test, feature = "test-support"))]
mod session_start_rule_tests {
    //! Who starts a relayed session, and when.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use infraternal_plugin_relay::{
        relay::{Limits, Relay},
        testing::{Authority, Purpose},
    };

    /// Records when this end was told to start its session.
    #[derive(Clone, Default)]
    struct Starts(Arc<Mutex<Vec<Instant>>>, bool);

    impl EndpointUpdater for Starts {
        fn starts_from_both_ends(&self) -> bool {
            !self.1
        }

        fn handshake_preparer(
            &self,
            _peer: &dataplane::Peer,
        ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
            Ok(Arc::new(|| Ok(())))
        }

        fn handshake_starter(
            &self,
            _peer: &dataplane::Peer,
        ) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
            let starts = self.0.clone();
            Ok(Arc::new(move || lock(&starts).push(Instant::now())))
        }

        fn route_mtu_updater(&self, _peer: &dataplane::Peer) -> RouteMtuUpdater {
            Arc::new(|_| Ok(()))
        }

        fn restorer(
            &self,
            _peer: &dataplane::Peer,
        ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
            Ok(Arc::new(|| Ok(())))
        }
    }

    /// Both ends of one pair are linked through a relay in this process. Each end's
    /// starts are returned, the lower key's first.
    async fn linked_pair(kernel: bool) -> (Starts, Starts) {
        let mut authority = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            authority.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let mut keys = [[11_u8; 32], [12_u8; 32]];
        keys.sort_by_key(|key| PairSecret::from_private(key).unwrap().public());
        let mut ends = Vec::new();
        for (own, other, label) in [(keys[0], keys[1], 1_u8), (keys[1], keys[0], 2)] {
            let (events, receiver) = mpsc::channel(64);
            let paths = RelayPaths::start(
                PairSecret::from_private(&own).unwrap(),
                9,
                vec![RelaySpec {
                    address: Some(relay.local_addr().unwrap()),
                    websocket: false,
                    name: "relay.example.org".into(),
                }],
                authority.issue(Purpose::Host(HostId([label; 16]))),
                events,
            )
            .unwrap();
            let mut starts = Starts(Arc::default(), kernel);
            let peer = dataplane::Peer {
                key: PairSecret::from_private(&other).unwrap().public(),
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
            };
            paths
                .relay_with_endpoint(&mut starts, HostId([3 - label; 16]), &peer)
                .await
                .unwrap();
            ends.push((starts, paths, receiver));
        }
        // sleep: both ends link and start; the start has no other signal here.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let starts = (ends[0].0.clone(), ends[1].0.clone());
        for (_, paths, _) in ends {
            paths.shutdown(false).await;
        }
        relay.close().await;
        starts
    }

    /// A peer that kept an old session never starts a new one, so an end that just
    /// restarted must start it whatever the order of the two keys, and at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn both_ends_start_a_relayed_session_at_once() {
        let (lower, higher) = linked_pair(false).await;
        let (lower, higher) = (lock(&lower.0).clone(), lock(&higher.0).clone());
        assert_eq!((lower.len(), higher.len()), (1, 1), "each end starts once");
        let apart = higher[0]
            .saturating_duration_since(lower[0])
            .max(lower[0].saturating_duration_since(higher[0]));
        assert!(apart < Duration::from_millis(500), "{apart:?}");
    }

    /// The kernel engine starts a session by resetting the peer, so only the lower key
    /// does it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kernel_ends_keep_the_lower_key_rule() {
        let (lower, higher) = linked_pair(true).await;
        assert_eq!((lock(&lower.0).len(), lock(&higher.0).len()), (1, 0));
    }
}

#[cfg(all(test, feature = "test-support"))]
mod network_change_tests {
    //! What a desktop's relay connection does when the host wakes or its network changes.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use infraternal_plugin_relay::{
        relay::{Limits, Relay},
        testing::{Authority, Purpose},
    };
    use tokio::time::timeout;

    /// A change that leaves packets leaving from the same address keeps the connection; a
    /// wake replaces it at once, without waiting for it to time out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wake_replaces_the_relay_connection_at_once() {
        let mut authority = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            authority.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let (events, mut received) = mpsc::channel(64);
        let paths = RelayPaths::start(
            PairSecret::from_private(&[21; 32]).unwrap(),
            9,
            vec![RelaySpec {
                address: Some(relay.local_addr().unwrap()),
                websocket: false,
                name: "relay.example.org".into(),
            }],
            authority.issue(Purpose::Host(HostId([5; 16]))),
            events,
        )
        .unwrap();
        let second = Duration::from_secs(1);
        let next = timeout(second, received.recv()).await.unwrap();
        assert_eq!(next, Some(Event::RelayUp { relay: 0 }));

        paths.network_changed(false);
        let quiet = timeout(Duration::from_millis(300), received.recv()).await;
        assert!(quiet.is_err(), "the same path keeps the relay: {quiet:?}");

        paths.network_changed(true);
        let down = timeout(second, received.recv()).await.unwrap();
        assert_eq!(down, Some(Event::RelayDown { relay: 0 }));
        let up = timeout(second, received.recv()).await.unwrap();
        assert_eq!(up, Some(Event::RelayUp { relay: 0 }));
        paths.shutdown(false).await;
        relay.close().await;
    }

    /// The source address of a connected socket is the one packets leave from; nothing is
    /// sent to find it.
    #[test]
    fn the_source_toward_this_host_is_loopback() {
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        assert_eq!(source_toward(target), Some(Ipv4Addr::LOCALHOST.into()));
    }
}

#[cfg(all(test, feature = "test-support"))]
mod mobile_retry_tests {
    //! Keep relay work bounded while a phone changes networks or cannot get online.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use infraternal_plugin_relay::testing::{Authority, Purpose};
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::watch;

    /// Count real stream open calls. Each attempt fails immediately.
    fn failing_carrier(attempts: Arc<AtomicUsize>) -> TcpFallback {
        let authority = Mutex::new(Authority::new());
        TcpFallback {
            open: Arc::new(move || {
                attempts.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
            }),
            credentials: Arc::new(move || {
                authority
                    .lock()
                    .unwrap()
                    .issue(Purpose::Host(HostId([3; 16])))
                    .try_into()
            }),
        }
    }

    /// An offline phone opens no carrier, and recovery starts a dial without waiting for backoff.
    #[tokio::test(start_paused = true)]
    async fn mobile_relay_waits_for_the_underlay() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let (available, network) = watch::channel(false);
        let (events, _) = mpsc::channel(1);
        let paths = RelayPaths::start_stream(
            PairSecret::from_private(&[1; 32]).unwrap(),
            9,
            "localhost".into(),
            failing_carrier(attempts.clone()),
            events,
            network,
        );
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(300)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::Relaxed), 0);
        available.send_replace(true);
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        paths.shutdown(false).await;
    }

    /// A reachable network with an unreachable relay ramps out to at least one minute.
    #[tokio::test(start_paused = true)]
    async fn mobile_relay_stops_retrying_every_five_seconds() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let (_available, network) = watch::channel(true);
        let (events, _) = mpsc::channel(1);
        let paths = RelayPaths::start_stream(
            PairSecret::from_private(&[1; 32]).unwrap(),
            9,
            "localhost".into(),
            failing_carrier(attempts.clone()),
            events,
            network,
        );
        tokio::task::yield_now().await;
        for _ in 0..60 {
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
        }
        let total = attempts.load(Ordering::Relaxed);
        assert!(
            (5..=16).contains(&total),
            "{total} attempts in five minutes"
        );
        paths.shutdown(false).await;
    }
}

/// Two restarted ends of a saved pair, and what moves them back to the direct path.
#[cfg(all(test, feature = "test-support", feature = "engine"))]
#[path = "relay_path_direct_tests.rs"]
mod candidate_return_tests;

/// Relayed recovery tests covering carry-again handshakes, replaced connections, and TCP counting.
#[cfg(all(test, feature = "test-support"))]
#[path = "relay_path_carry_tests.rs"]
mod carry_tests;
