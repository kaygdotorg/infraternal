//! The relay service: forwards `WireGuard` ciphertext between linked hosts as QUIC DATAGRAMs [131,163,313].
//!
//! Any node with a server-purpose identity can run it (D313 Q3). It never holds
//! a mesh key: it sees only the 4-byte link id and opaque ciphertext. A link
//! forms only when two different hosts asked for the same opaque pair token
//! (D402 Q8: requests never name the other host); the relay then hands both
//! the same id and forwards each frame unchanged to the other end, so
//! forwarding is one table read and one `send_datagram` with no copy. A token
//! has at most two requesters; a third is ignored, so nobody can join a pair
//! that is already waiting or linked. The relay keeps counters only, never a
//! per-pair log.
//!
//! Everything is bounded: pre-authentication handshakes, hosts, requests per
//! host, the control writer queue, per-connection QUIC buffers (see `tls`) and
//! shared global, per-host and per-pair DATAGRAM forwarding budgets. A host
//! that reconnects replaces its previous connection; its links end and form
//! again from the new requests.
//! The same UDP port answers authenticated address probes (`probe`), which are
//! taken out in front of quinn so a relay needs one port.

use crate::refusals::{PROCESS_REPORTER, Reason, Refusals};
use crate::{
    probe::{self, ProbeKey},
    stream::{self, Frame},
    tls,
    wire::{self, HostId, LinkId, Notice, Request, Token},
};
use quinn::{AsyncUdpSocket, UdpPoller, udp};
use std::{
    collections::HashMap,
    fmt, io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Notify, mpsc, watch},
};

const QUEUE_ACCOUNTING_UNIT_BYTES: usize = 1024;
const QUEUE_ENTRY_OVERHEAD_BYTES: usize = 128;
const GLOBAL_FORWARD_QUEUE_BYTES: usize = 64 * 1024 * 1024;
const PAIR_FORWARD_QUEUE_BYTES: usize = 256 * 1024;
/// One source host may retain at most one sixteenth of the global queue.
const HOST_FORWARD_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const GLOBAL_FORWARD_QUEUE_UNITS: usize = GLOBAL_FORWARD_QUEUE_BYTES / QUEUE_ACCOUNTING_UNIT_BYTES;
const PAIR_FORWARD_QUEUE_UNITS: usize = PAIR_FORWARD_QUEUE_BYTES / QUEUE_ACCOUNTING_UNIT_BYTES;
const HOST_FORWARD_QUEUE_UNITS: usize = HOST_FORWARD_QUEUE_BYTES / QUEUE_ACCOUNTING_UNIT_BYTES;
const MAX_HANDSHAKES: usize = 256;
const MAX_HANDSHAKES_PER_IP: usize = 8;

/// Read a local QUIC TLS alert. An alert sent by the peer can claim any reason.
fn quic_refusal(error: &quinn::ConnectionError) -> Option<Reason> {
    use rustls::AlertDescription::{
        BadCertificate, BadCertificateStatusResponse, CertificateExpired, CertificateRequired,
        CertificateRevoked, CertificateUnknown, DecryptError, NoApplicationProtocol, UnknownCA,
        UnsupportedCertificate,
    };
    let quinn::ConnectionError::TransportError(error) = error else {
        return None;
    };
    let code = |alert: rustls::AlertDescription| quinn::TransportErrorCode::crypto(alert.into());
    if error.code == code(NoApplicationProtocol) {
        return Some(Reason::Alpn);
    }
    // Rustls also uses decrypt_error for invalid certificate signatures.
    // Quinn keeps the local Rustls reason for this error. Use it only to
    // distinguish a certificate failure from other decrypt_error alerts.
    let bad_signature =
        error.code == code(DecryptError) && error.reason.starts_with("invalid peer certificate:");
    let certificate_alert = [
        BadCertificate,
        BadCertificateStatusResponse,
        CertificateExpired,
        CertificateRequired,
        CertificateRevoked,
        CertificateUnknown,
        UnknownCA,
        UnsupportedCertificate,
    ]
    .into_iter()
    .any(|alert| error.code == code(alert));
    (bad_signature || certificate_alert).then_some(Reason::Certificate)
}

/// Read only the local error from the stream's TLS acceptor.
fn stream_refusal(error: &io::Error) -> Option<Reason> {
    match error.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::NoApplicationProtocol => Some(Reason::Alpn),
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
            Some(Reason::Certificate)
        }
        _ => None,
    }
}

/// Resource bounds; every table and queue in the relay has one.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Connected hosts.
    pub hosts: usize,
    /// Outstanding link requests per host.
    pub requests_per_host: usize,
    /// In-flight TLS handshakes and control hellos across the relay.
    pub handshakes: usize,
    /// In-flight TLS handshakes and control hellos from one source IP.
    pub handshakes_per_ip: usize,
    /// Time allowed for authentication and the control hello.
    pub handshake: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            hosts: 4_096,
            requests_per_host: 1_024,
            handshakes: MAX_HANDSHAKES,
            handshakes_per_ip: MAX_HANDSHAKES_PER_IP,
            handshake: Duration::from_secs(5),
        }
    }
}

/// Verified account and sign-in session scope passed by the entrance to [`StreamAcceptor::serve_browser`].
///
/// The relay checks that the coordinator-signed [`crate::browser_lease::BrowserLeasePayload`]
/// matches both `account_id` and `session_id` before admitting the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserAdmissionScope {
    /// Authenticated account identifier bound to the browser's live WebSocket session.
    pub account_id: [u8; 16],
    /// Authenticated sign-in session identifier bound to the browser's live WebSocket session.
    pub session_id: [u8; 16],
}

/// Decides whether a verified host may use this relay (membership, revocation).
pub type Admission = Arc<dyn Fn(HostId) -> bool + Send + Sync>;

/// Cumulative counters, read without locks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub hosts: usize,
    pub links: usize,
    pub forwarded: u64,
    pub dropped: u64,
    pub probes_answered: u64,
    pub probes_refused: u64,
}

#[derive(Default)]
struct Counters {
    forwarded: AtomicU64,
    dropped: AtomicU64,
    probes_answered: AtomicU64,
    probes_refused: AtomicU64,
}

#[derive(Default)]
struct PreAuthCounts {
    total: usize,
    by_ip: HashMap<IpAddr, usize>,
}

/// Caps tasks that have not completed the authenticated control hello.
struct PreAuthLimiter {
    max_total: usize,
    max_per_ip: usize,
    counts: Mutex<PreAuthCounts>,
}

impl PreAuthLimiter {
    fn new(max_total: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            counts: Mutex::new(PreAuthCounts::default()),
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PreAuthPermit> {
        let ip = canonical_ip(ip);
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let source_count = counts.by_ip.get(&ip).copied().unwrap_or_default();
        if counts.total >= self.max_total || source_count >= self.max_per_ip {
            return None;
        }
        counts.total += 1;
        *counts.by_ip.entry(ip).or_default() += 1;
        Some(PreAuthPermit {
            limiter: self.clone(),
            ip,
        })
    }
}

/// Releases one global and one source-IP handshake slot when dropped.
struct PreAuthPermit {
    limiter: Arc<PreAuthLimiter>,
    ip: IpAddr,
}

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert!(counts.total > 0, "pre-auth handshake count underflow");
        counts.total = counts.total.saturating_sub(1);
        let remove_source = if let Some(source_count) = counts.by_ip.get_mut(&self.ip) {
            debug_assert!(*source_count > 0, "source-IP handshake count underflow");
            *source_count = source_count.saturating_sub(1);
            *source_count == 0
        } else {
            false
        };
        if remove_source {
            counts.by_ip.remove(&self.ip);
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Distinguish QUIC's connection identity from locally assigned stream IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionId {
    /// Quinn's stable connection ID.
    Quic(usize),
    /// A stream registered by this process.
    Stream(u64),
}

/// The send side of a connected host. Both transports share the same link table.
#[derive(Clone)]
enum Connection {
    /// Send through the existing QUIC datagram queue.
    Quic(quinn::Connection),
    /// Queue packets for a bounded TLS stream writer.
    Stream {
        id: u64,
        datagrams: mpsc::Sender<bytes::Bytes>,
        close: watch::Sender<bool>,
    },
}

impl Connection {
    /// Identify a connection across reconnects and both transports.
    fn stable_id(&self) -> ConnectionId {
        match self {
            Self::Quic(connection) => ConnectionId::Quic(connection.stable_id()),
            Self::Stream { id, .. } => ConnectionId::Stream(*id),
        }
    }

    /// The per-host slot for this carrier. A second connection replaces only its own kind.
    fn slot(&self) -> usize {
        usize::from(matches!(self, Self::Stream { .. }))
    }

    /// Close the transport and cause its registration to be released.
    fn close(&self, code: u32, reason: &[u8]) {
        match self {
            Self::Quic(connection) => connection.close(code.into(), reason),
            Self::Stream { close, .. } => {
                close.send_replace(true);
            }
        }
    }

    /// Send without waiting for a slow receiver. The frame owns its budget until sent or dropped.
    fn send_datagram(&self, datagram: bytes::Bytes) -> bool {
        match self {
            Self::Quic(connection) => connection.send_datagram(datagram).is_ok(),
            Self::Stream { datagrams, .. } => datagrams.try_send(datagram).is_ok(),
        }
    }
}

/// One authenticated carrier and its bounded control queue.
struct Leg {
    connection: Connection,
    notices: mpsc::Sender<Notice>,
    /// The one pair a browser stream's lease binds it to (`None` for hosts, which carry many).
    /// A browser stream has no other use once that pair is unlinked, so the relay closes it then:
    /// a browser that stopped reading must not keep its queued datagrams, and the sending node's
    /// forwarding budget they hold, after its link is gone.
    bound: Option<Token>,
}

/// A host can hold QUIC and TCP together. Both charge the same request and forwarding budgets.
struct Host {
    legs: [Option<Leg>; 2],
    wants: HashMap<Token, u8>,
    datagrams: Arc<QueueBudget>,
}

impl Host {
    /// The carriers that requested this pair, in QUIC then TCP order.
    fn legs_for(&self, token: Token) -> [Option<Connection>; 2] {
        let mask = self.wants.get(&token).copied().unwrap_or_default();
        std::array::from_fn(|slot| {
            self.legs[slot]
                .as_ref()
                .filter(|_| mask & (1 << slot) != 0)
                .map(|leg| leg.connection.clone())
        })
    }
}

/// A nonblocking byte budget. Reservations travel with queued `Bytes` owners,
/// so a capacity limit reflects memory still retained by Quinn's send queue.
/// Async stream senders can wait on `released` when a slow receiver temporarily fills a budget.
struct QueueBudget {
    max_units: usize,
    queued_units: AtomicUsize,
    released: Notify,
}

impl QueueBudget {
    /// Create a queue budget capped at `max_units` accounting units.
    fn new(max_units: usize) -> Self {
        Self {
            max_units,
            queued_units: AtomicUsize::new(0),
            released: Notify::new(),
        }
    }

    fn reserve(self: &Arc<Self>, units: usize) -> Option<QueueReservation> {
        if units == 0 {
            return None;
        }
        let mut queued = self.queued_units.load(Ordering::Relaxed);
        loop {
            let next = queued.checked_add(units)?;
            if next > self.max_units {
                return None;
            }
            match self.queued_units.compare_exchange_weak(
                queued,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(QueueReservation {
                        budget: self.clone(),
                        units,
                    });
                }
                Err(observed) => queued = observed,
            }
        }
    }
}

/// Releases a budget reservation when its forwarded datagram is no longer queued.
struct QueueReservation {
    budget: Arc<QueueBudget>,
    units: usize,
}

impl Drop for QueueReservation {
    fn drop(&mut self) {
        let previous = self
            .budget
            .queued_units
            .fetch_sub(self.units, Ordering::Relaxed);
        debug_assert!(previous >= self.units, "queue reservation released twice");
        self.budget.released.notify_waiters();
    }
}

/// Adds budget ownership to an existing payload without copying its bytes.
struct ForwardedDatagram {
    payload: bytes::Bytes,
    _global: QueueReservation,
    _host: QueueReservation,
    _pair: QueueReservation,
}

impl AsRef<[u8]> for ForwardedDatagram {
    fn as_ref(&self) -> &[u8] {
        self.payload.as_ref()
    }
}

fn queue_units(datagram_len: usize) -> Option<usize> {
    datagram_len
        .checked_add(QUEUE_ENTRY_OVERHEAD_BYTES)?
        .checked_add(QUEUE_ACCOUNTING_UNIT_BYTES - 1)
        .map(|rounded| rounded / QUEUE_ACCOUNTING_UNIT_BYTES)
}

fn queue_forward_datagram(
    global: &Arc<QueueBudget>,
    host: &Arc<QueueBudget>,
    pair: &Arc<QueueBudget>,
    payload: bytes::Bytes,
) -> Option<bytes::Bytes> {
    let units = queue_units(payload.len())?;
    let pair_reservation = pair.reserve(units)?;
    let host_reservation = host.reserve(units)?;
    let global_reservation = global.reserve(units)?;
    Some(bytes::Bytes::from_owner(ForwardedDatagram {
        payload,
        _global: global_reservation,
        _host: host_reservation,
        _pair: pair_reservation,
    }))
}

/// The two authenticated carrier registrations joined by one link.
type LinkEnds = [(HostId, Connection); 2];

/// A formed link and its share of the pair's forwarding budget.
struct Link {
    ends: LinkEnds,
    datagrams: Arc<QueueBudget>,
    /// Flips to `true` the instant this link is withdrawn so blocked async sends abort immediately.
    ended: watch::Sender<bool>,
}

/// Every table of the relay, behind one lock.
///
/// Invariants: `requesters[t]` holds one or two different hosts that request the token on
/// at least one carrier. `pairs[t]` maps the token to one or two links between those hosts.
/// The links share one pair budget and never overlap on the same carrier.
#[derive(Default)]
struct Table {
    hosts: HashMap<HostId, Host>,
    links: HashMap<LinkId, Link>,
    requesters: HashMap<Token, Vec<HostId>>,
    /// Optional target-host constraint required by a browser peer lease (`(browser, token) -> target`).
    expected_peers: HashMap<(HostId, Token), HostId>,
    pairs: HashMap<Token, [Option<LinkId>; 2]>,
    retired_datagrams: HashMap<Token, Weak<QueueBudget>>,
    retired_host_datagrams: HashMap<HostId, Weak<QueueBudget>>,
    next: u32,
}

impl Table {
    /// Look up a host only when this connection still owns its registration.
    fn current(&self, host: HostId, connection: ConnectionId) -> Option<&Leg> {
        self.hosts
            .get(&host)?
            .legs
            .iter()
            .flatten()
            .find(|entry| entry.connection.stable_id() == connection)
    }

    fn allocate(&mut self) -> LinkId {
        loop {
            self.next = self.next.wrapping_add(1);
            if self.next != 0 && !self.links.contains_key(&LinkId(self.next)) {
                return LinkId(self.next);
            }
        }
    }

    /// The forwarding budget for the pair named `key`, reusing one old datagrams still hold.
    fn datagrams_for_pair(&mut self, key: Token) -> Arc<QueueBudget> {
        self.retired_datagrams
            .remove(&key)
            .and_then(|budget| budget.upgrade())
            .unwrap_or_else(|| Arc::new(QueueBudget::new(PAIR_FORWARD_QUEUE_UNITS)))
    }

    fn datagrams_for_host(&mut self, host: HostId) -> Arc<QueueBudget> {
        self.retired_host_datagrams
            .remove(&host)
            .and_then(|budget| budget.upgrade())
            .unwrap_or_else(|| Arc::new(QueueBudget::new(HOST_FORWARD_QUEUE_UNITS)))
    }

    /// Retain a weak lookup while old forwarded datagrams still own this host's budget.
    fn retire_host_datagrams(&mut self, host: HostId, budget: &Arc<QueueBudget>) {
        if Arc::strong_count(budget) <= 1 {
            return;
        }
        self.retired_host_datagrams
            .insert(host, Arc::downgrade(budget));
        if self.retired_host_datagrams.len() > GLOBAL_FORWARD_QUEUE_UNITS {
            self.retired_host_datagrams
                .retain(|_, budget| budget.strong_count() > 0);
        }
    }

    /// Retain only a weak lookup while old QUIC datagrams still own this pair's budget.
    fn retire_datagrams(&mut self, key: Token, budget: &Arc<QueueBudget>) {
        if Arc::strong_count(budget) <= 1 {
            return;
        }
        self.retired_datagrams.insert(key, Arc::downgrade(budget));
        if self.retired_datagrams.len() > GLOBAL_FORWARD_QUEUE_UNITS {
            self.retired_datagrams
                .retain(|_, budget| budget.strong_count() > 0);
        }
    }

    /// Record that `host` asks for `token`. Returns false when two other hosts already hold
    /// it: a token names one pair, so a third requester is never let in.
    fn add_requester(&mut self, host: HostId, token: Token) -> bool {
        let requesters = self.requesters.entry(token).or_default();
        if requesters.contains(&host) {
            return true;
        }
        if requesters.len() >= 2 {
            return false;
        }
        requesters.push(host);
        true
    }

    /// Withdraw one carrier's request. The logical requester leaves only with its last leg.
    fn withdraw(&mut self, host: HostId, slot: usize, token: Token) {
        let Some(entry) = self.hosts.get_mut(&host) else {
            return;
        };
        let Some(mask) = entry
            .wants
            .get_mut(&token)
            .filter(|mask| **mask & (1 << slot) != 0)
        else {
            return;
        };
        *mask &= !(1 << slot);
        if *mask == 0 {
            entry.wants.remove(&token);
            self.remove_requester(host, token);
        }
        self.reconcile(token);
    }

    /// Forget one logical request, regardless of the number of carriers that held it.
    fn remove_requester(&mut self, host: HostId, token: Token) {
        self.expected_peers.remove(&(host, token));
        if let Some(requesters) = self.requesters.get_mut(&token) {
            requesters.retain(|requester| *requester != host);
            if requesters.is_empty() {
                self.requesters.remove(&token);
            }
        }
    }

    /// Revoke the whole identity under one lock so neither carrier can be promoted.
    fn revoke(&mut self, host: HostId) {
        if let Some(entry) = self.hosts.remove(&host) {
            for leg in entry.legs.iter().flatten() {
                leg.connection.close(1, b"not admitted");
            }
            self.retire_host_datagrams(host, &entry.datagrams);
            for token in entry.wants.into_keys() {
                self.remove_requester(host, token);
                self.reconcile(token);
            }
        }
    }

    /// Form disjoint QUIC and TCP links when both ends have them. A mixed link serves
    /// pairs with no common carrier. Each carrier sees at most one link per token.
    fn desired(&self, token: Token) -> [Option<LinkEnds>; 2] {
        let Some(&[a, b]) = self.requesters.get(&token).map(Vec::as_slice) else {
            return [None, None];
        };
        if self
            .expected_peers
            .get(&(a, token))
            .is_some_and(|expected| *expected != b)
            || self
                .expected_peers
                .get(&(b, token))
                .is_some_and(|expected| *expected != a)
        {
            return [None, None];
        }
        let first = self.hosts[&a].legs_for(token);
        let second = self.hosts[&b].legs_for(token);
        let mut same = std::array::from_fn(|slot| {
            Some([(a, first[slot].clone()?), (b, second[slot].clone()?)])
        });
        if same.iter().all(Option::is_none)
            && let (Some(first), Some(second)) = (
                first.into_iter().flatten().next(),
                second.into_iter().flatten().next(),
            )
        {
            same[0] = Some([(a, first), (b, second)]);
        }
        same
    }

    /// Keep unchanged links and their IDs when a standby arrives or its sibling dies.
    /// Withdraw replaced links before announcing new ones on the same carrier.
    fn reconcile(&mut self, token: Token) {
        let desired = self.desired(token);
        let mut ids = self.pairs.remove(&token).unwrap_or_default();
        let budget = ids
            .iter()
            .flatten()
            .find_map(|id| self.links.get(id))
            .map(|link| link.datagrams.clone());
        for (id, desired) in ids.iter_mut().zip(&desired) {
            let Some(old_id) = *id else { continue };
            let Some(old) = self.links.get(&old_id) else {
                continue;
            };
            if desired.as_ref().is_some_and(|new| {
                old.ends
                    .iter()
                    .zip(new)
                    .all(|((host, connection), (next_host, next))| {
                        host == next_host && connection.stable_id() == next.stable_id()
                    })
            }) {
                continue;
            }
            for (host, connection) in &old.ends {
                if let Some(leg) = self.current(*host, connection.stable_id()) {
                    notify(leg, Notice::Unlinked { token });
                }
            }
            if let Some(removed) = self.links.remove(&old_id) {
                removed.ended.send_replace(true);
            }
            *id = None;
        }
        if desired.iter().all(Option::is_none) {
            if let Some(budget) = budget {
                self.retire_datagrams(token, &budget);
            }
            return;
        }
        let budget = budget.unwrap_or_else(|| self.datagrams_for_pair(token));
        for (id, ends) in ids.iter_mut().zip(desired) {
            if let (None, Some(ends)) = (*id, ends) {
                let linked = self.allocate();
                for (host, connection) in &ends {
                    if let Some(leg) = self.current(*host, connection.stable_id()) {
                        notify(leg, Notice::Linked { token, id: linked });
                    }
                }
                let (ended, _) = watch::channel(false);
                self.links.insert(
                    linked,
                    Link {
                        ends,
                        datagrams: budget.clone(),
                        ended,
                    },
                );
                *id = Some(linked);
            }
        }
        self.pairs.insert(token, ids);
    }

    /// Remove one carrier and reconcile only the pairs it asked for.
    fn remove_leg(&mut self, host: HostId, slot: usize) {
        let Some(entry) = self.hosts.get_mut(&host) else {
            return;
        };
        entry.legs[slot] = None;
        let tokens: Vec<_> = entry
            .wants
            .iter()
            .filter_map(|(token, mask)| (mask & (1 << slot) != 0).then_some(*token))
            .collect();
        for token in tokens {
            self.withdraw(host, slot, token);
        }
        if self.hosts[&host].legs.iter().all(Option::is_none)
            && let Some(entry) = self.hosts.remove(&host)
        {
            self.retire_host_datagrams(host, &entry.datagrams);
        }
    }
}

/// A host whose notice queue is full is not reading its control stream;
/// closing it is the only bounded choice. A browser stream whose one pair is unlinked is closed
/// too: its writer may be blocked on a browser that stopped reading, and closing is what makes
/// the stream drop its queue and release the sending node's forwarding budget.
fn notify(host: &Leg, notice: Notice) {
    let ends_bound_pair = matches!(notice, Notice::Unlinked { token } if host.bound == Some(token));
    if host.notices.try_send(notice).is_err() {
        host.connection.close(2, b"control queue full");
    } else if ends_bound_pair {
        host.connection.close(4, b"pair unlinked");
    }
}

/// Relay state seen by both transports and the authenticated UDP address probes.
struct Shared {
    /// Let namespace tests keep links live while dropping encrypted tunnel data.
    #[cfg(feature = "test-support")]
    drop_tunnel_data: AtomicBool,
    table: RwLock<Table>,
    probes: RwLock<HashMap<u64, ProbeKey>>,
    counters: Counters,
    datagrams: Arc<QueueBudget>,
    pre_auth: Arc<PreAuthLimiter>,
    /// Aggregate refusal counts for both carrier listeners.
    refusals: Option<Arc<Refusals>>,
    limits: Limits,
    admission: Admission,
    /// Current mutual TLS configuration for new stream handshakes, absent for browser-only relays.
    stream_tls: RwLock<Option<Arc<rustls::ServerConfig>>>,
    /// Monotonic IDs for connections without a Quinn identity.
    stream_ids: AtomicU64,
    /// Once set, reject registrations that race relay shutdown.
    stopping: AtomicBool,
}

impl fmt::Debug for Shared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("relay")
    }
}

impl Shared {
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Table> {
        self.table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Read the current host and link table.
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Table> {
        self.table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a fixed refusal reason for the process reporter.
    fn record_refusal(&self, reason: Reason) {
        if let Some(refusals) = &self.refusals {
            refusals.record(reason);
        }
    }

    /// Add an admitted host after rechecking its leaf under the host-table lock.
    ///
    /// Keeping this check in the insertion critical section prevents `recheck()` from missing a
    /// host that became revoked while it was opening its control stream.
    fn register(
        &self,
        host: HostId,
        connection: &Connection,
        notices: mpsc::Sender<Notice>,
    ) -> bool {
        self.register_bound(host, connection, notices, None)
    }

    /// [`Self::register`] for a carrier bound to one pair (`bound`), which the relay closes as
    /// soon as that pair is unlinked (see [`Leg::bound`]).
    fn register_bound(
        &self,
        host: HostId,
        connection: &Connection,
        notices: mpsc::Sender<Notice>,
        bound: Option<Token>,
    ) -> bool {
        let mut table = self.write();
        // The TLS admission check happens before the client sends its control hello. Recheck
        // under the table lock so `recheck()` cannot miss a host that is still opening that
        // stream and then have `register()` admit it after revocation.
        if self.stopping.load(Ordering::Acquire) || !(self.admission)(host) {
            return false;
        }
        let slot = connection.slot();
        if let Some(previous) = table.hosts.get(&host) {
            if let Some(previous) = &previous.legs[slot] {
                previous
                    .connection
                    .close(3, b"replaced by a newer connection");
                table.remove_leg(host, slot);
            }
        } else if table.hosts.len() >= self.limits.hosts {
            return false;
        }
        if !table.hosts.contains_key(&host) {
            let datagrams = table.datagrams_for_host(host);
            table.hosts.insert(
                host,
                Host {
                    legs: [None, None],
                    wants: HashMap::new(),
                    datagrams,
                },
            );
        }
        if let Some(entry) = table.hosts.get_mut(&host) {
            entry.legs[slot] = Some(Leg {
                connection: connection.clone(),
                notices,
                bound,
            });
        }
        true
    }

    /// Apply an opaque pair request to the carrier that sent it, optionally binding the expected
    /// remote peer identity (used by browser leases to enforce `target_host_id`).
    fn request(&self, host: HostId, connection: ConnectionId, request: Request) -> bool {
        self.request_with_target(host, connection, request, None)
    }

    /// Apply a pair request with an optional `expected_target` host constraint.
    fn request_with_target(
        &self,
        host: HostId,
        connection: ConnectionId,
        request: Request,
        expected_target: Option<HostId>,
    ) -> bool {
        let mut table = self.write();
        let Some(slot) = table
            .current(host, connection)
            .map(|leg| leg.connection.slot())
        else {
            return false;
        };
        match request {
            Request::Link(token) => {
                let entry = &table.hosts[&host];
                let mask = entry.wants.get(&token).copied().unwrap_or_default();
                if mask & (1 << slot) != 0 {
                    return true;
                }
                if mask == 0 && entry.wants.len() >= self.limits.requests_per_host {
                    return false;
                }
                // Two identities own a token, regardless of the number of carriers.
                if table.add_requester(host, token) {
                    if let Some(target) = expected_target {
                        table.expected_peers.insert((host, token), target);
                    }
                    if let Some(entry) = table.hosts.get_mut(&host) {
                        entry.wants.insert(token, mask | (1 << slot));
                    }
                    table.reconcile(token);
                }
            }
            Request::Unlink(token) => table.withdraw(host, slot, token),
        }
        true
    }

    /// Retire an ended connection without touching its replacement or sibling.
    fn unregister(&self, host: HostId, connection: ConnectionId) {
        let mut table = self.write();
        if let Some(slot) = table
            .current(host, connection)
            .map(|leg| leg.connection.slot())
        {
            table.remove_leg(host, slot);
        }
    }

    /// Forward a budgeted frame only to the other end of one of this connection's links.
    fn forward(&self, connection: ConnectionId, datagram: bytes::Bytes) {
        #[cfg(feature = "test-support")]
        if self.drop_tunnel_data.load(Ordering::Relaxed)
            && wire::split(&datagram).is_some_and(|(_, payload)| {
                payload.len() > 32 && payload.starts_with(&[4, 0, 0, 0])
            })
        {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some((id, _)) = wire::split(&datagram) else {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let table = self.read();
        let target = table.links.get(&id).and_then(|link| {
            let [(first_host, first), (second_host, second)] = &link.ends;
            if first.stable_id() == connection {
                Some((*first_host, second, &link.datagrams))
            } else if second.stable_id() == connection {
                Some((*second_host, first, &link.datagrams))
            } else {
                None
            }
        });
        // A frame for a link the sender is not part of, or one that ended,
        // is dropped: forwarding is never a way to reach an unlinked host.
        let forwarded = target.is_some_and(|(source, target, pair_budget)| {
            table.hosts.get(&source).is_some_and(|host| {
                queue_forward_datagram(&self.datagrams, &host.datagrams, pair_budget, datagram)
                    .is_some_and(|datagram| target.send_datagram(datagram))
            })
        });
        let counter = if forwarded {
            &self.counters.forwarded
        } else {
            &self.counters.dropped
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Forward one datagram with async backpressure when the peer leg is a bounded stream carrier.
    ///
    /// Waits for both a stream channel permit and forwarding budget release under slow-receiver
    /// pressure (zero silent drops), wakes immediately if the link is withdrawn or the target
    /// closes, and re-verifies under the table read lock that `id` still links `connection` to
    /// `target` before enqueueing so no queued send can ever outlive link withdrawal.
    async fn forward_async(&self, connection: ConnectionId, datagram: bytes::Bytes) -> bool {
        let Some((id, _)) = wire::split(&datagram) else {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let lookup = {
            let table = self.read();
            table.links.get(&id).and_then(|link| {
                let [(first_host, first), (second_host, second)] = &link.ends;
                let (source, target) = if first.stable_id() == connection {
                    (*first_host, second)
                } else if second.stable_id() == connection {
                    (*second_host, first)
                } else {
                    return None;
                };
                let host_budget = table.hosts.get(&source)?.datagrams.clone();
                Some((
                    host_budget,
                    target.clone(),
                    link.datagrams.clone(),
                    link.ended.subscribe(),
                ))
            })
        };
        let Some((host_budget, target, pair_budget, mut link_ended)) = lookup else {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let target_id = target.stable_id();
        let forwarded = match target {
            Connection::Quic(conn) => {
                queue_forward_datagram(&self.datagrams, &host_budget, &pair_budget, datagram)
                    .is_some_and(|frame| conn.send_datagram(frame).is_ok())
            }
            Connection::Stream {
                datagrams, close, ..
            } => {
                let mut closing = close.subscribe();
                // 1. Wait for a bounded stream slot, aborting immediately on link withdrawal or close.
                let permit = tokio::select! {
                    biased;
                    _ = link_ended.wait_for(|ended| *ended) => {
                        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    _ = closing.wait_for(|closed| *closed) => {
                        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    reserved = datagrams.reserve() => {
                        if let Ok(permit) = reserved {
                            permit
                        } else {
                            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                            return false;
                        }
                    }
                };
                // 2. Wait for queue budget capacity under slow-receiver pressure without dropping.
                let frame = loop {
                    if *link_ended.borrow() || *closing.borrow() {
                        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    let pair_wait = pair_budget.released.notified();
                    let host_wait = host_budget.released.notified();
                    let global_wait = self.datagrams.released.notified();
                    if let Some(frame) = queue_forward_datagram(
                        &self.datagrams,
                        &host_budget,
                        &pair_budget,
                        datagram.clone(),
                    ) {
                        break frame;
                    }
                    tokio::select! {
                        biased;
                        _ = link_ended.wait_for(|ended| *ended) => {
                            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                            return false;
                        }
                        _ = closing.wait_for(|closed| *closed) => {
                            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                            return false;
                        }
                        () = pair_wait => {}
                        () = host_wait => {}
                        () = global_wait => {}
                    }
                };
                // 3. Re-verify link liveness under the table read lock right before enqueueing so
                // a frame can never outlive link withdrawal.
                let still_linked = {
                    let table = self.read();
                    table.links.get(&id).is_some_and(|link| {
                        let [(_, first), (_, second)] = &link.ends;
                        (first.stable_id() == connection && second.stable_id() == target_id)
                            || (second.stable_id() == connection && first.stable_id() == target_id)
                    })
                };
                if !still_linked || *link_ended.borrow() || *closing.borrow() {
                    drop(frame);
                    drop(permit);
                    self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                permit.send(frame);
                true
            }
        };
        let counter = if forwarded {
            &self.counters.forwarded
        } else {
            &self.counters.dropped
        };
        counter.fetch_add(1, Ordering::Relaxed);
        forwarded
    }

    fn answer(&self, payload: &[u8], source: SocketAddr) -> Option<[u8; probe::LEN]> {
        let session = probe::session(payload)?;
        let probes = self
            .probes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let reply = probes.get(&session)?.answer(payload, source);
        let counter = if reply.is_some() {
            &self.counters.probes_answered
        } else {
            &self.counters.probes_refused
        };
        counter.fetch_add(1, Ordering::Relaxed);
        reply
    }
}

/// The UDP socket under quinn; it answers probes and hides them from QUIC.
///
/// When the relay runs on a socket it was handed (`fenced`, [`Relay::start_on`]), the same
/// kernel socket outlives this relay and the next relay reads it through its own clone
/// (D436, #892 plan r10). Once the relay is stopping, a fenced socket neither reads nor
/// writes: receives stay pending, so datagrams wait in the kernel queue for the next relay,
/// and sends are dropped as if sent. From then on only one endpoint touches the kernel
/// socket, even while this relay's driver still runs out its close.
#[derive(Debug)]
struct ProbeSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    shared: Arc<Shared>,
    /// Whether the kernel socket is shared with later relays, so stopping must fence it.
    fenced: bool,
}

impl ProbeSocket {
    /// Whether this socket must no longer touch the kernel socket: a shared socket under a
    /// stopping relay. A socket the relay bound itself is never fenced, so its close frames
    /// still go out as before.
    fn retired(&self) -> bool {
        self.fenced && self.shared.stopping.load(Ordering::Acquire)
    }
}

impl AsyncUdpSocket for ProbeSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &udp::Transmit<'_>) -> io::Result<()> {
        if self.retired() {
            // Dropped as if sent: the next relay owns the socket now, and an error would only
            // make this driver retry.
            return Ok(());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.retired() {
            // Never read again: what arrives now belongs to the next relay on this socket.
            // No waker is kept, so this driver is not woken for it either.
            return Poll::Pending;
        }
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for (meta, buf) in meta.iter_mut().zip(bufs.iter()).take(count) {
            // A probe never shares a 4-tuple with QUIC, so a coalesced
            // receive of probe-sized segments that starts with one is all probes.
            if meta.stride != probe::LEN || !probe::is_probe(&buf[..probe::LEN.min(meta.len)]) {
                continue;
            }
            for segment in buf[..meta.len].chunks(probe::LEN) {
                if let Some(reply) = self.shared.answer(segment, meta.addr) {
                    // A full socket buffer drops the reply; the node retries. The reply goes
                    // through the fenced `try_send`, so a stopping relay sends none.
                    let _ = self.try_send(&udp::Transmit {
                        destination: meta.addr,
                        ecn: None,
                        contents: &reply,
                        segment_size: None,
                        src_ip: meta.dst_ip,
                    });
                }
            }
            // quinn skips a zero-length receive.
            meta.len = 0;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// A running relay. Dropping it without [`Relay::close`] also stops it.
pub struct Relay {
    endpoint: quinn::Endpoint,
    shared: Arc<Shared>,
    accept: tokio::task::JoinHandle<()>,
}

impl Relay {
    /// Bind `listen` and start accepting authenticated hosts.
    /// # Errors
    /// Fails on bind errors or an invalid identity.
    pub fn start(
        listen: SocketAddr,
        credentials: tls::Credentials,
        limits: Limits,
        admission: Admission,
    ) -> io::Result<Self> {
        Self::start_reporting(
            std::net::UdpSocket::bind(listen)?,
            false,
            credentials,
            limits,
            admission,
            PROCESS_REPORTER.clone(),
        )
    }

    /// Start accepting authenticated hosts on `socket`, a UDP socket that is already bound
    /// (D436, #892 plan r8).
    ///
    /// This is how a node without root serves the relay's low port: the service manager binds
    /// it and the server hands the node a copy. Pass a fresh clone of that socket for each
    /// relay (`try_clone`), never the copy itself, so the socket outlives every relay. Before
    /// the next relay starts on another clone, call [`Relay::close_streams`] on this one: from
    /// then on this relay neither reads nor writes the shared socket.
    /// # Errors
    /// Fails on an invalid identity or a socket the runtime cannot use.
    pub fn start_on(
        socket: std::net::UdpSocket,
        credentials: tls::Credentials,
        limits: Limits,
        admission: Admission,
    ) -> io::Result<Self> {
        Self::start_reporting(
            socket,
            true,
            credentials,
            limits,
            admission,
            PROCESS_REPORTER.clone(),
        )
    }

    /// Start the relay on `socket` with the process reporter shared by its listeners.
    /// `fenced` says the socket is shared with later relays (see [`ProbeSocket`]).
    fn start_reporting(
        socket: std::net::UdpSocket,
        fenced: bool,
        credentials: tls::Credentials,
        limits: Limits,
        admission: Admission,
        refusals: Option<Arc<Refusals>>,
    ) -> io::Result<Self> {
        let stream_tls = Arc::new(tls::stream_server_config(credentials)?);
        let config = tls::quic_server_config((*stream_tls).clone())?;
        let shared = Arc::new(Shared {
            #[cfg(feature = "test-support")]
            drop_tunnel_data: AtomicBool::new(false),
            table: RwLock::new(Table::default()),
            probes: RwLock::new(HashMap::new()),
            counters: Counters::default(),
            datagrams: Arc::new(QueueBudget::new(GLOBAL_FORWARD_QUEUE_UNITS)),
            pre_auth: PreAuthLimiter::new(limits.handshakes, limits.handshakes_per_ip),
            refusals,
            limits,
            admission,
            stream_tls: RwLock::new(Some(stream_tls)),
            stream_ids: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
        });
        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        // quinn's wrapper makes the socket non-blocking itself, which also covers a handed one.
        let socket = Arc::new(ProbeSocket {
            inner: runtime.wrap_udp_socket(socket)?,
            shared: shared.clone(),
            fenced,
        });
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(config),
            socket,
            runtime,
        )?;
        let accept = tokio::spawn(accept(endpoint.clone(), shared.clone()));
        Ok(Self {
            endpoint,
            shared,
            accept,
        })
    }

    /// Expose the stream entrance to the same relay table as the UDP listener.
    #[must_use]
    pub fn stream_acceptor(&self) -> StreamAcceptor {
        StreamAcceptor(self.shared.clone())
    }

    /// Drop tunnel data in the fixture while keeping the relay handshake and link probes live.
    #[cfg(feature = "test-support")]
    pub fn drop_tunnel_data_for_test(&self) {
        self.shared.drop_tunnel_data.store(true, Ordering::Relaxed);
    }

    /// Mark the relay as stopping and end every stream connection. It never waits.
    ///
    /// Call it before a new relay starts on another clone of the same socket
    /// ([`Relay::start_on`]): from this call on, this relay neither reads nor writes that
    /// socket, so the two never share it, even while [`Relay::close`] is still running.
    /// [`Relay::close`] and dropping the relay call it too.
    pub fn close_streams(&self) {
        self.shared.stopping.store(true, Ordering::Release);
        for host in self.shared.read().hosts.values() {
            if let Some(stream) = &host.legs[1] {
                stream.connection.close(0, b"relay stopped");
            }
        }
    }

    /// The bound UDP address.
    /// # Errors
    /// Fails if the socket address cannot be read.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Serve `credentials` (a renewed relay leaf) to every new handshake from now on.
    /// Connections already open keep the leaf they were made with until they end.
    /// # Errors
    /// Refuses credentials the TLS stack cannot use; the old leaf keeps serving.
    pub fn set_credentials(&self, credentials: tls::Credentials) -> io::Result<()> {
        let stream_tls = Arc::new(tls::stream_server_config(credentials)?);
        let quic = tls::quic_server_config((*stream_tls).clone())?;
        self.endpoint.set_server_config(Some(quic));
        *self
            .shared
            .stream_tls
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stream_tls);
        Ok(())
    }

    /// Ask the admission callback again about every connected host and close each one it
    /// now refuses, ending its links (D402 Q3: a leaf checked at its handshake can be
    /// revoked later). Call it whenever what admission reads has changed.
    pub fn recheck(&self) {
        let mut table = self.shared.write();
        let refused: Vec<_> = table
            .hosts
            .keys()
            .copied()
            .filter(|host| !(self.shared.admission)(*host))
            .collect();
        for host in refused {
            table.revoke(host);
        }
    }

    /// Current table sizes and cumulative counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        let table = self.shared.read();
        let counters = &self.shared.counters;
        Stats {
            hosts: table.hosts.len(),
            links: table.pairs.len(),
            forwarded: counters.forwarded.load(Ordering::Relaxed),
            dropped: counters.dropped.load(Ordering::Relaxed),
            probes_answered: counters.probes_answered.load(Ordering::Relaxed),
            probes_refused: counters.probes_refused.load(Ordering::Relaxed),
        }
    }

    /// Stop accepting, close every connection and wait briefly for the close to send.
    pub async fn close(self) {
        self.close_streams();
        self.accept.abort();
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"relay stopped");
        let _ = tokio::time::timeout(Duration::from_secs(1), self.endpoint.wait_idle()).await;
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(refusals) = &self.shared.refusals {
            refusals.flush();
        }
        self.close_streams();
        self.accept.abort();
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"relay stopped");
    }
}

async fn accept(endpoint: quinn::Endpoint, shared: Arc<Shared>) {
    while let Some(incoming) = endpoint.accept().await {
        let Some(permit) = shared.pre_auth.try_acquire(incoming.remote_address().ip()) else {
            incoming.refuse();
            continue;
        };
        tokio::spawn(serve(incoming, shared.clone(), permit));
    }
}

/// Serve one incoming connection: admit it, read its control stream, forward its datagrams.
async fn serve(incoming: quinn::Incoming, shared: Arc<Shared>, pre_auth: PreAuthPermit) {
    let limit = shared.limits.handshake;
    let connection = match tokio::time::timeout(limit, incoming).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) => {
            if let Some(reason) = quic_refusal(&error) {
                shared.record_refusal(reason);
            }
            return;
        }
        Err(_) => return,
    };
    let host = tls::peer_host(&connection);
    if host.is_none() {
        shared.record_refusal(Reason::Certificate);
    }
    let Some(host) = host.filter(|host| (shared.admission)(*host)) else {
        connection.close(quinn::VarInt::from_u32(1), b"not admitted");
        return;
    };
    let Ok(key) = ProbeKey::from_connection(&connection) else {
        connection.close(quinn::VarInt::from_u32(1), b"no probe key");
        return;
    };
    let opened = tokio::time::timeout(limit, async {
        let (send, mut recv) = connection.accept_bi().await.ok()?;
        let mut hello = [0; 4];
        recv.read_exact(&mut hello).await.ok()?;
        if hello != tls::HELLO {
            shared.record_refusal(Reason::Hello);
        }
        (hello == tls::HELLO).then_some((send, recv))
    })
    .await;
    let Ok(Some((mut send, mut recv))) = opened else {
        connection.close(quinn::VarInt::from_u32(1), b"no control hello");
        return;
    };
    let (notices, mut queue) = mpsc::channel::<Notice>(64);
    if !shared.register(host, &Connection::Quic(connection.clone()), notices) {
        connection.close(quinn::VarInt::from_u32(4), b"relay full");
        return;
    }
    drop(pre_auth);
    let session = key.session();
    // A colliding 64-bit session only leaves the newer connection without probes.
    let owns_session = match shared
        .probes
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(session)
    {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(key);
            true
        }
        std::collections::hash_map::Entry::Occupied(_) => false,
    };
    let id = ConnectionId::Quic(connection.stable_id());
    let writer = async {
        while let Some(notice) = queue.recv().await {
            let (bytes, len) = notice.encode();
            if send.write_all(&bytes[..len]).await.is_err() {
                break;
            }
        }
    };
    let control = async {
        let mut kind = [0; 1];
        let mut body = [0; wire::MAX_MESSAGE];
        loop {
            if recv.read_exact(&mut kind).await.is_err() {
                break;
            }
            let Some(len) = wire::request_len(kind[0]) else {
                break;
            };
            if recv.read_exact(&mut body[..len]).await.is_err() {
                break;
            }
            let Some(request) = Request::decode(kind[0], &body[..len]) else {
                break;
            };
            if !shared.request(host, id, request) {
                break;
            }
        }
    };
    let datagrams = async {
        while let Ok(datagram) = connection.read_datagram().await {
            shared.forward(id, datagram);
        }
    };
    // A host's leaf stops admitting it when it expires, even mid-connection (D402 Q3). One
    // timer per connection, armed once: an idle relay still has no periodic wakeup.
    let expiry = expire(tls::peer_not_after(&connection));
    tokio::select! {
        () = writer => {}
        () = control => {}
        () = datagrams => {}
        () = expiry => {}
    }
    shared.unregister(host, id);
    if owns_session {
        shared
            .probes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session);
    }
    connection.close(quinn::VarInt::from_u32(0), b"control ended");
}

/// Close a live session when the authenticated host leaf expires.
async fn expire(not_after: Option<i64>) {
    let left = not_after.and_then(|not_after| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        u64::try_from(not_after).ok()?.checked_sub(now)
    });
    tokio::time::sleep(Duration::from_secs(left.unwrap_or(0))).await;
}

/// Retire an authenticated stream even if its carrier owner cancels the task.
struct StreamRegistration<'a> {
    relay: &'a Shared,
    host: HostId,
    id: ConnectionId,
}

impl Drop for StreamRegistration<'_> {
    /// Remove only this registration. A reconnect may already have replaced it.
    fn drop(&mut self) {
        self.relay.unregister(self.host, self.id);
    }
}

/// Accept mutual TLS over an upgraded connection, using the relay's existing admission,
/// revocations, link tokens, forwarding budgets and counters.
#[derive(Clone)]
pub struct StreamAcceptor(Arc<Shared>);

impl StreamAcceptor {
    /// Run one stream until the connection ends. The source is the address of the local
    /// bridge unless it can authoritatively pass through the client's source address.
    pub async fn serve(&self, carrier: impl AsyncRead + AsyncWrite + Unpin, source: IpAddr) {
        self.serve_admitting(carrier, source, None).await;
    }

    /// Run one stream from the app's HTTPS entrance (see [`crate::stream::bridge`]): bytes
    /// toward the entrance are framed until the host is registered, then a marker tells the
    /// entrance to release that client's proof capacity.
    pub async fn serve_bridged(
        &self,
        carrier: impl AsyncRead + AsyncWrite + Unpin,
        source: IpAddr,
    ) {
        let (framed, admit) = crate::stream::bridge::AdmissionFramed::new(carrier);
        self.serve_admitting(framed, source, Some(admit)).await;
    }

    /// The shared stream path. `admit` is signalled right after registration succeeds, and
    /// before the HELLO reply, so the marker always precedes the first authenticated byte.
    async fn serve_admitting(
        &self,
        carrier: impl AsyncRead + AsyncWrite + Unpin,
        source: IpAddr,
        admit: Option<crate::stream::bridge::Admit>,
    ) {
        let shared = &self.0;
        let Some(permit) = shared.pre_auth.try_acquire(source) else {
            return;
        };
        let Some(config) = shared
            .stream_tls
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        let handshake = async {
            let mut stream = match tokio_rustls::TlsAcceptor::from(config)
                .accept(carrier)
                .await
            {
                Ok(stream) => stream,
                Err(error) => {
                    if let Some(reason) = stream_refusal(&error) {
                        shared.record_refusal(reason);
                    }
                    return None;
                }
            };
            let peer = stream.get_ref().1;
            if peer.alpn_protocol() != Some(tls::ALPN) {
                shared.record_refusal(Reason::Alpn);
                return None;
            }
            let leaf = peer.peer_certificates()?.first()?.as_ref();
            let host = tls::leaf_host(leaf);
            if host.is_none() {
                shared.record_refusal(Reason::Certificate);
            }
            let host = host.filter(|host| (shared.admission)(*host))?;
            let expires = tls::leaf_not_after(leaf)?;
            let mut hello = [0; tls::HELLO.len()];
            stream.read_exact(&mut hello).await.ok()?;
            if hello != tls::HELLO {
                shared.record_refusal(Reason::Hello);
            }
            (hello == tls::HELLO).then_some((stream, host, expires))
        };
        let Ok(Some((stream, host, expires))) =
            tokio::time::timeout(shared.limits.handshake, handshake).await
        else {
            return;
        };
        self.carry(stream, host, permit, admit, expire(Some(expires)))
            .await;
    }

    /// Serve the relay paths of the mesh node that runs inside this same process, over an
    /// in-process byte stream that never leaves memory. The server's embedded node has no
    /// host leaf to present (it is not an enrolled host), so it cannot pass the TLS entrance.
    /// Owning the far end of `carrier` in this process is the authentication: no socket or
    /// listener ever hands one to a remote client.
    ///
    /// `host` names the registration in the relay table. Use the relay's own id
    /// ([`crate::tls::relay_id`]), which no enrolled host can hold, so the node can never
    /// replace a host's registration. The client still opens with [`tls::HELLO`] and waits
    /// for the reply, exactly as on the TLS entrance; only the inner TLS is absent.
    pub async fn serve_own_node(
        &self,
        mut carrier: impl AsyncRead + AsyncWrite + Unpin,
        host: HostId,
    ) {
        let shared = &self.0;
        let mut hello = [0; tls::HELLO.len()];
        let greeted = tokio::time::timeout(shared.limits.handshake, carrier.read_exact(&mut hello));
        if !matches!(greeted.await, Ok(Ok(_))) || hello != tls::HELLO {
            return;
        }
        // The process's own node holds no leaf, so nothing expires it.
        self.carry(carrier, host, (), None, std::future::pending())
            .await;
    }

    /// Register `host` on an authenticated stream, then move its frames until the stream
    /// ends, the relay closes it, or `ends` finishes. `permit` is the pre-auth slot, held
    /// until registration so a flood of unregistered streams stays bounded.
    async fn carry(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        host: HostId,
        permit: impl Sized,
        admit: Option<crate::stream::bridge::Admit>,
        ends: impl std::future::Future<Output = ()>,
    ) {
        let shared = &self.0;
        let (notices, queue) = mpsc::channel(stream::CONTROL_QUEUE);
        let (datagrams, outgoing) = mpsc::channel(stream::DATAGRAM_QUEUE);
        let (close, mut closing) = watch::channel(false);
        let id = shared.stream_ids.fetch_add(1, Ordering::Relaxed);
        let connection = Connection::Stream {
            id,
            datagrams,
            close,
        };
        if !shared.register(host, &connection, notices) {
            return;
        }
        drop(permit);
        if let Some(admit) = admit {
            admit.admit();
        }
        let id = connection.stable_id();
        let _registration = StreamRegistration {
            relay: shared,
            host,
            id,
        };
        // Registration is the only point that can acknowledge a host, and every exit below
        // unregisters it. The close signal also interrupts a backed-up handshake reply.
        let io = async {
            stream.write_all(&tls::HELLO).await?;
            stream.flush().await?;
            let (mut reader, writer) = tokio::io::split(stream);
            let read = async {
                while let Ok(frame) = Frame::read(&mut reader).await {
                    match frame {
                        Frame::Control(bytes) => {
                            let Some(request) = Request::decode(bytes[0], &bytes[1..]) else {
                                break;
                            };
                            if !shared.request(host, id, request) {
                                break;
                            }
                        }
                        Frame::Datagram(bytes) => shared.forward(id, bytes),
                    }
                }
            };
            tokio::select! {
                () = read => {},
                () = write_stream(writer, queue, outgoing) => {},
            }
            io::Result::Ok(())
        };
        tokio::select! {
            _ = io => {}
            _ = closing.changed() => {}
            () = ends => {}
        }
    }

    /// Construct an in-process relay acceptor backed by the same forwarding table, limits, and
    /// pre-auth budgets as [`Relay`], without binding a UDP listener.
    #[must_use]
    pub fn in_process(limits: Limits, admission: Admission) -> Self {
        Self(Arc::new(Shared {
            #[cfg(feature = "test-support")]
            drop_tunnel_data: AtomicBool::new(false),
            table: RwLock::new(Table::default()),
            probes: RwLock::new(HashMap::new()),
            counters: Counters::default(),
            datagrams: Arc::new(QueueBudget::new(GLOBAL_FORWARD_QUEUE_UNITS)),
            pre_auth: PreAuthLimiter::new(limits.handshakes, limits.handshakes_per_ip),
            // The in-process acceptor has no service stderr reporter for refusals.
            refusals: None,
            limits,
            admission,
            stream_tls: RwLock::new(None),
            stream_ids: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
        }))
    }

    /// Snapshot live host, link, and datagram counters for this relay table.
    #[must_use]
    pub fn stats(&self) -> Stats {
        let table = self.0.read();
        Stats {
            hosts: table.hosts.len(),
            links: table.links.len(),
            forwarded: self.0.counters.forwarded.load(Ordering::Relaxed),
            dropped: self.0.counters.dropped.load(Ordering::Relaxed),
            probes_answered: self.0.counters.probes_answered.load(Ordering::Relaxed),
            probes_refused: self.0.counters.probes_refused.load(Ordering::Relaxed),
        }
    }

    /// Admit one browser mesh peer over a server-authenticated WebSocket carrier using a
    /// coordinator-signed lease and the browser's one-time connection secret (D163, D434, #580).
    ///
    /// The browser speaks first, so admission costs one message and no extra round trip (see
    /// [`crate::browser_lease`] for the wire layout and why no browser signature is needed).
    ///
    /// Calls `on_admitted` as soon as the peer is registered in the relay table so the HTTPS
    /// entrance can lift its pre-auth read cap and release its source slot. Enforces that the
    /// browser only links or unlinks the exact `pair_token` bound in its verified lease, applies
    /// async backpressure on forwarded ciphertext, and terminates immediately if `revoked` flips to
    /// `true` (sign-out, account removal, or permission removal).
    ///
    /// # Errors
    /// Returns [`crate::browser_lease::LeaseError`] when the lease is unsigned, malformed,
    /// expired, replayed, or fails the connection proof. Transport I/O, revocation, and capacity
    /// refusals return `Ok(())` after closing the carrier.
    pub async fn serve_browser(
        &self,
        carrier: &mut (impl AsyncRead + AsyncWrite + Unpin),
        source: IpAddr,
        verifier: &crate::browser_lease::BrowserLeaseVerifier,
        scope: BrowserAdmissionScope,
        revoked: watch::Receiver<bool>,
        on_admitted: impl FnOnce(),
    ) -> Result<(), crate::browser_lease::LeaseError> {
        self.serve_browser_admitting(
            carrier,
            source,
            verifier,
            move |leased| std::future::ready(leased == scope),
            revoked,
            on_admitted,
        )
        .await
    }

    /// Admit one browser mesh peer as [`Self::serve_browser`] does, but let `admit` decide
    /// whether the scope in the verified lease may use this stream, instead of comparing it
    /// with one scope known before the upgrade.
    ///
    /// For an entrance that cannot know the caller before it reads the lease: a browser
    /// extension's WebSocket carries no cookie and no header, so the scope its signed lease
    /// names is all there is. `admit` runs once, only after the lease's signature, expiry,
    /// one-time use and connection proof all verified, and before the stream is registered.
    /// It must answer `false` for any scope it does not know to be live (fail closed). It may
    /// keep what it needs from the scope, for example to watch that scope's revocation and
    /// flip `revoked`, which this method keeps watching for the stream's whole life.
    ///
    /// `admit` answers with a future, so the decision can await a durable check (a database
    /// read of the scope's session) and is complete before the peer hears
    /// `HANDSHAKE_ADMITTED`: nothing is registered or written to the carrier while it runs. It
    /// gets the relay's handshake time ([`Limits::handshake`]) of its own; one that takes
    /// longer is a refusal, so a stalled check cannot hold a pre-authentication slot.
    ///
    /// # Errors
    /// As [`Self::serve_browser`]; a scope `admit` refuses is
    /// [`crate::browser_lease::LeaseError::ScopeMismatch`].
    pub async fn serve_browser_admitting<Admission>(
        &self,
        carrier: &mut (impl AsyncRead + AsyncWrite + Unpin),
        source: IpAddr,
        verifier: &crate::browser_lease::BrowserLeaseVerifier,
        admit: impl FnOnce(BrowserAdmissionScope) -> Admission,
        mut revoked: watch::Receiver<bool>,
        on_admitted: impl FnOnce(),
    ) -> Result<(), crate::browser_lease::LeaseError>
    where
        Admission: std::future::Future<Output = bool>,
    {
        use crate::browser_lease::{
            HANDSHAKE_ADMITTED, HANDSHAKE_LEASE, LeaseError, MAX_SIGNED_LEASE_BYTES,
            PROOF_SECRET_BYTES,
        };

        if *revoked.borrow() {
            return Err(LeaseError::ScopeMismatch);
        }
        let shared = &self.0;
        let Some(permit) = shared.pre_auth.try_acquire(source) else {
            return Ok(());
        };

        let handshake = async {
            let mut header = [0_u8; 3];
            carrier
                .read_exact(&mut header)
                .await
                .map_err(|_| LeaseError::Malformed)?;
            if header[0] != HANDSHAKE_LEASE {
                return Err(LeaseError::Malformed);
            }
            let lease_len = usize::from(u16::from_be_bytes([header[1], header[2]]));
            if lease_len == 0 || lease_len > MAX_SIGNED_LEASE_BYTES {
                return Err(LeaseError::Malformed);
            }
            let mut lease_bytes = vec![0_u8; lease_len];
            carrier
                .read_exact(&mut lease_bytes)
                .await
                .map_err(|_| LeaseError::Malformed)?;
            let mut secret = [0_u8; PROOF_SECRET_BYTES];
            carrier
                .read_exact(&mut secret)
                .await
                .map_err(|_| LeaseError::Malformed)?;
            verifier.verify(&lease_bytes, &secret)
        };

        let payload = match tokio::time::timeout(shared.limits.handshake, handshake).await {
            Ok(Ok(payload)) => payload,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(LeaseError::Expired),
        };
        if *revoked.borrow() {
            return Err(LeaseError::ScopeMismatch);
        }
        let decision = admit(BrowserAdmissionScope {
            account_id: payload.account_id,
            session_id: payload.session_id,
        });
        // A decision that outlasts the handshake time is a refusal (fail closed).
        let admitted = tokio::time::timeout(shared.limits.handshake, decision)
            .await
            .unwrap_or(false);
        if !admitted || *revoked.borrow() || !(shared.admission)(payload.peer_id) {
            return Err(LeaseError::ScopeMismatch);
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let remaining_secs = payload.expires_at.saturating_sub(now_secs);
        if remaining_secs <= 0 {
            return Err(LeaseError::Expired);
        }
        let bound_token = Token(payload.pair_token);
        let expected_target = payload.target_host_id;

        let (notices, queue) = mpsc::channel(stream::CONTROL_QUEUE);
        let (datagrams, outgoing) = mpsc::channel(stream::DATAGRAM_QUEUE);
        let (close, mut closing) = watch::channel(false);
        let id = shared.stream_ids.fetch_add(1, Ordering::Relaxed);
        let connection = Connection::Stream {
            id,
            datagrams,
            close,
        };
        if !shared.register_bound(payload.peer_id, &connection, notices, Some(bound_token)) {
            return Ok(());
        }
        drop(permit);
        on_admitted();

        let stable_id = connection.stable_id();
        let _registration = StreamRegistration {
            relay: shared,
            host: payload.peer_id,
            id: stable_id,
        };

        let io = async {
            carrier.write_all(&[HANDSHAKE_ADMITTED]).await?;
            carrier.flush().await?;
            let (mut reader, writer) = tokio::io::split(carrier);
            let read = async {
                while let Ok(frame) = Frame::read(&mut reader).await {
                    match frame {
                        Frame::Control(bytes) => {
                            let Some(request) = Request::decode(bytes[0], &bytes[1..]) else {
                                break;
                            };
                            let token_matches = match request {
                                Request::Link(token) | Request::Unlink(token) => {
                                    token == bound_token
                                }
                            };
                            if !token_matches {
                                break;
                            }
                            if !shared.request_with_target(
                                payload.peer_id,
                                stable_id,
                                request,
                                Some(expected_target),
                            ) {
                                break;
                            }
                        }
                        Frame::Datagram(bytes) => {
                            if !shared.forward_async(stable_id, bytes).await {
                                break;
                            }
                        }
                    }
                }
            };
            tokio::select! {
                () = read => {},
                () = write_stream(writer, queue, outgoing) => {},
            }
            io::Result::Ok(())
        };
        tokio::select! {
            _ = io => {}
            _ = closing.changed() => {}
            // The lease bounds admission only: an admitted stream lives until the browser closes
            // it, its session is revoked, or the relay closes it. D416: a working connection does
            // not stop because its grant aged; sign-out and revocation still end it here.
            _ = revoked.wait_for(|is_revoked| *is_revoked) => {}
        }
        Ok(())
    }

    /// Attach a local in-process peer (such as the server's browser-mesh bridge) directly to the
    /// relay forwarding table. Dropping the returned [`LocalRelayPeer`] unregisters it cleanly.
    #[must_use]
    pub fn attach_local_peer(&self, host: HostId) -> Option<LocalRelayPeer> {
        let shared = &self.0;
        let (notices_tx, notices_rx) = mpsc::channel(stream::CONTROL_QUEUE);
        let (datagrams_tx, datagrams_rx) = mpsc::channel(stream::DATAGRAM_QUEUE);
        let (close, closing) = watch::channel(false);
        let id = shared.stream_ids.fetch_add(1, Ordering::Relaxed);
        let connection = Connection::Stream {
            id,
            datagrams: datagrams_tx,
            close,
        };
        if !shared.register(host, &connection, notices_tx) {
            return None;
        }
        let stable_id = connection.stable_id();
        Some(LocalRelayPeer {
            shared: shared.clone(),
            host,
            id: stable_id,
            notices: notices_rx,
            datagrams: datagrams_rx,
            closing,
        })
    }
}

/// Next control notice or forwarded datagram delivered to a [`LocalRelayPeer`].
#[derive(Debug)]
pub enum LocalRelayEvent {
    /// A link state notice (`Linked` or `Unlinked`).
    Notice(Notice),
    /// A forwarded datagram (`[4-byte link_id][ciphertext]`).
    Datagram(bytes::Bytes),
}

/// An in-process peer registered in the relay forwarding table.
pub struct LocalRelayPeer {
    shared: Arc<Shared>,
    host: HostId,
    id: ConnectionId,
    notices: mpsc::Receiver<Notice>,
    datagrams: mpsc::Receiver<bytes::Bytes>,
    closing: watch::Receiver<bool>,
}

impl LocalRelayPeer {
    /// Request a relay link for opaque pair `token`.
    #[must_use]
    pub fn link(&self, token: Token) -> bool {
        self.shared
            .request(self.host, self.id, Request::Link(token))
    }

    /// Withdraw a relay link for opaque pair `token`.
    #[must_use]
    pub fn unlink(&self, token: Token) -> bool {
        self.shared
            .request(self.host, self.id, Request::Unlink(token))
    }

    /// Forward one `WireGuard` ciphertext datagram over an established `link_id`.
    pub fn send_datagram(&self, link_id: LinkId, ciphertext: &[u8]) {
        let mut frame = Vec::with_capacity(wire::HEADER + ciphertext.len());
        frame.extend_from_slice(&link_id.0.to_be_bytes());
        frame.extend_from_slice(ciphertext);
        self.shared.forward(self.id, bytes::Bytes::from(frame));
    }

    /// Forward one `WireGuard` ciphertext datagram with async backpressure to stream peers.
    pub async fn send_datagram_async(&self, link_id: LinkId, ciphertext: &[u8]) -> bool {
        self.sender().send_datagram_async(link_id, ciphertext).await
    }

    /// A handle that forwards this peer's datagrams from other tasks, so one slow link can wait
    /// for its own room while the peer keeps receiving and serving its other links. It forwards
    /// only while this peer is registered and only over links this peer is part of.
    #[must_use]
    pub fn sender(&self) -> LocalRelaySender {
        LocalRelaySender {
            shared: Arc::clone(&self.shared),
            id: self.id,
        }
    }

    /// Wait for the next control notice (`Linked` / `Unlinked`), or `None` if closed.
    pub async fn recv_notice(&mut self) -> Option<Notice> {
        tokio::select! {
            notice = self.notices.recv() => notice,
            _ = self.closing.changed() => None,
        }
    }

    /// Wait for the next forwarded datagram (`[4-byte link_id][ciphertext]`), or `None` if closed.
    pub async fn recv_datagram(&mut self) -> Option<bytes::Bytes> {
        tokio::select! {
            packet = self.datagrams.recv() => packet,
            _ = self.closing.changed() => None,
        }
    }

    /// Wait for either the next control notice or the next forwarded datagram, prioritizing notices.
    pub async fn recv(&mut self) -> Option<LocalRelayEvent> {
        tokio::select! {
            biased;
            notice = self.notices.recv() => notice.map(LocalRelayEvent::Notice),
            packet = self.datagrams.recv() => packet.map(LocalRelayEvent::Datagram),
            _ = self.closing.changed() => None,
        }
    }
}

/// The sending half of a [`LocalRelayPeer`], cloneable into per-link tasks
/// ([`LocalRelayPeer::sender`]). It carries no authority of its own: the relay checks every
/// datagram against the peer's links, and once the peer is dropped nothing it sends is forwarded.
#[derive(Clone)]
pub struct LocalRelaySender {
    shared: Arc<Shared>,
    id: ConnectionId,
}

impl LocalRelaySender {
    /// Forward one `WireGuard` ciphertext datagram over `link_id`, waiting for the receiving
    /// leg's room (no silent drop). Returns `false` once the link ended or the target closed.
    pub async fn send_datagram_async(&self, link_id: LinkId, ciphertext: &[u8]) -> bool {
        let mut frame = Vec::with_capacity(wire::HEADER + ciphertext.len());
        frame.extend_from_slice(&link_id.0.to_be_bytes());
        frame.extend_from_slice(ciphertext);
        self.shared
            .forward_async(self.id, bytes::Bytes::from(frame))
            .await
    }
}

impl Drop for LocalRelayPeer {
    fn drop(&mut self) {
        self.shared.unregister(self.host, self.id);
    }
}

/// Write notices ahead of datagrams, bounding how much packet traffic can delay control.
async fn write_stream(
    mut writer: impl AsyncWrite + Unpin,
    mut notices: mpsc::Receiver<Notice>,
    mut datagrams: mpsc::Receiver<bytes::Bytes>,
) {
    loop {
        let frame = tokio::select! {
            biased;
            notice = notices.recv() => {
                let Some(notice) = notice else { break };
                let (bytes, len) = notice.encode();
                Frame::Control(bytes::Bytes::copy_from_slice(&bytes[..len]))
            }
            packet = datagrams.recv() => {
                let Some(packet) = packet else { break };
                Frame::Datagram(packet)
            }
        };
        if frame.write(&mut writer).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
/// Regressions for global and per-pair forwarding memory reservations.
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod datagram_budget_tests {
    use super::*;

    #[test]
    fn forwarded_datagrams_share_storage_and_hold_global_and_pair_budgets_until_released() {
        let global = Arc::new(QueueBudget::new(4));
        let first_host = Arc::new(QueueBudget::new(4));
        let second_host = Arc::new(QueueBudget::new(2));
        let third_host = Arc::new(QueueBudget::new(2));
        let first_pair = Arc::new(QueueBudget::new(2));
        let second_pair = Arc::new(QueueBudget::new(2));
        let third_pair = Arc::new(QueueBudget::new(2));
        let frame = || bytes::Bytes::from_static(&[0x5a; 900]);

        let first_frame = frame();
        let first_pointer = first_frame.as_ptr();
        let first = queue_forward_datagram(&global, &first_host, &first_pair, first_frame)
            .expect("first pair can reserve its queue budget");
        assert_eq!(
            first.as_ptr(),
            first_pointer,
            "the payload buffer is shared"
        );
        assert_eq!(global.queued_units.load(Ordering::Relaxed), 2);
        assert_eq!(first_pair.queued_units.load(Ordering::Relaxed), 2);
        assert!(queue_forward_datagram(&global, &first_host, &first_pair, frame()).is_none());

        let shared = first.clone();
        drop(first);
        assert_eq!(global.queued_units.load(Ordering::Relaxed), 2);
        assert_eq!(first_pair.queued_units.load(Ordering::Relaxed), 2);

        let second = queue_forward_datagram(&global, &second_host, &second_pair, frame())
            .expect("another pair can use the remaining global budget");
        assert_eq!(global.queued_units.load(Ordering::Relaxed), 4);
        assert!(queue_forward_datagram(&global, &third_host, &third_pair, frame()).is_none());
        assert_eq!(third_host.queued_units.load(Ordering::Relaxed), 0);

        drop(shared);
        assert_eq!(global.queued_units.load(Ordering::Relaxed), 2);
        assert_eq!(first_pair.queued_units.load(Ordering::Relaxed), 0);
        let third = queue_forward_datagram(&global, &third_host, &third_pair, frame())
            .expect("dropping the final shared buffer releases its reservation");
        assert_eq!(global.queued_units.load(Ordering::Relaxed), 4);

        drop((second, third));
        assert_eq!(global.queued_units.load(Ordering::Relaxed), 0);
        assert_eq!(second_pair.queued_units.load(Ordering::Relaxed), 0);
        assert_eq!(third_pair.queued_units.load(Ordering::Relaxed), 0);
        assert_eq!(first_host.queued_units.load(Ordering::Relaxed), 0);
        assert_eq!(second_host.queued_units.load(Ordering::Relaxed), 0);
        assert_eq!(third_host.queued_units.load(Ordering::Relaxed), 0);
    }

    /// A pair that links again keeps the budget its old, still-queued datagrams hold.
    #[test]
    fn relinking_same_pair_keeps_its_cap_while_old_datagrams_remain_queued() {
        let pair = Token([1; 16]);
        let mut table = Table::default();
        let first = table.datagrams_for_pair(pair);
        let held = first
            .reserve(PAIR_FORWARD_QUEUE_UNITS - 1)
            .expect("first link can reserve all but one unit");
        table.retire_datagrams(pair, &first);
        drop(first);

        let relinked = table.datagrams_for_pair(pair);
        assert_eq!(
            relinked.queued_units.load(Ordering::Relaxed),
            PAIR_FORWARD_QUEUE_UNITS - 1
        );
        assert!(relinked.reserve(2).is_none());

        drop(held);
        assert_eq!(relinked.queued_units.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn one_host_cannot_exhaust_global_budget_across_256_backpressured_pairs() {
        let global = Arc::new(QueueBudget::new(GLOBAL_FORWARD_QUEUE_UNITS));
        let attacker = Arc::new(QueueBudget::new(HOST_FORWARD_QUEUE_UNITS));
        let pairs = (0..256)
            .map(|_| Arc::new(QueueBudget::new(PAIR_FORWARD_QUEUE_UNITS)))
            .collect::<Vec<_>>();
        let frame = || bytes::Bytes::from_static(&[0x5a; 1_400]);
        let mut held = Vec::new();

        loop {
            let mut queued_in_round = false;
            for pair in &pairs {
                if let Some(datagram) = queue_forward_datagram(&global, &attacker, pair, frame()) {
                    held.push(datagram);
                    queued_in_round = true;
                }
            }
            if !queued_in_round {
                break;
            }
        }

        assert_eq!(
            attacker.queued_units.load(Ordering::Relaxed),
            HOST_FORWARD_QUEUE_UNITS,
            "the source host should stop at its aggregate quota"
        );
        assert_eq!(
            global.queued_units.load(Ordering::Relaxed),
            HOST_FORWARD_QUEUE_UNITS,
            "all queue budgets must charge the same forwarded storage"
        );
        assert!(global.queued_units.load(Ordering::Relaxed) < GLOBAL_FORWARD_QUEUE_UNITS);
        let unrelated_host = Arc::new(QueueBudget::new(HOST_FORWARD_QUEUE_UNITS));
        let unrelated_pair = Arc::new(QueueBudget::new(PAIR_FORWARD_QUEUE_UNITS));
        assert!(
            queue_forward_datagram(&global, &unrelated_host, &unrelated_pair, frame()).is_some(),
            "one host holding 256 pairs consumed the budget for unrelated pairs"
        );
    }

    #[test]
    fn reconnecting_host_reuses_its_budget_while_old_datagrams_remain_queued() {
        let host = HostId([1; 16]);
        let mut table = Table::default();
        let first = table.datagrams_for_host(host);
        let held = first
            .reserve(HOST_FORWARD_QUEUE_UNITS - 1)
            .expect("first connection can reserve all but one unit");
        table.retire_host_datagrams(host, &first);
        drop(first);

        let reconnected = table.datagrams_for_host(host);
        assert_eq!(
            reconnected.queued_units.load(Ordering::Relaxed),
            HOST_FORWARD_QUEUE_UNITS - 1
        );
        assert!(reconnected.reserve(2).is_none());

        drop(held);
        assert_eq!(reconnected.queued_units.load(Ordering::Relaxed), 0);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod pre_auth_limit_tests {
    use super::*;

    #[test]
    fn pending_handshakes_are_bounded_globally_and_per_source_ip() {
        let limiter = PreAuthLimiter::new(2, 1);
        let first_ip = "192.0.2.1".parse().unwrap();
        let mapped_first_ip = "::ffff:192.0.2.1".parse().unwrap();
        let second_ip = "192.0.2.2".parse().unwrap();
        let third_ip = "192.0.2.3".parse().unwrap();

        let first = limiter
            .try_acquire(first_ip)
            .expect("first source is below both caps");
        assert!(limiter.try_acquire(first_ip).is_none());
        assert!(limiter.try_acquire(mapped_first_ip).is_none());
        let second = limiter
            .try_acquire(second_ip)
            .expect("another source may use the global capacity");
        assert!(limiter.try_acquire(third_ip).is_none());

        drop(first);
        let replacement = limiter
            .try_acquire(first_ip)
            .expect("dropping a permit releases its source and global slots");
        drop((second, replacement));
    }
}

/// Tests for browser relay backpressure, pair-token enforcement, and live revocation (#580).
#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod browser_relay_tests {
    use super::*;
    use crate::browser_lease::{
        BrowserLeaseIssuer, HANDSHAKE_ADMITTED, HANDSHAKE_LEASE, PROOF_SECRET_BYTES,
        proof_commitment, random_connection_secret,
    };

    /// Send the browser's single admission message: the signed lease and its connection secret.
    async fn send_lease(
        client: &mut tokio::io::DuplexStream,
        signed_lease: &[u8],
        secret: &[u8; PROOF_SECRET_BYTES],
    ) {
        let lease_len = u16::try_from(signed_lease.len()).unwrap();
        let mut message = Vec::with_capacity(3 + signed_lease.len() + PROOF_SECRET_BYTES);
        message.push(HANDSHAKE_LEASE);
        message.extend_from_slice(&lease_len.to_be_bytes());
        message.extend_from_slice(signed_lease);
        message.extend_from_slice(secret);
        client.write_all(&message).await.unwrap();
        client.flush().await.unwrap();
    }

    /// Complete the browser-side admission over `client` and link `token`.
    async fn admit_and_link(
        client: &mut tokio::io::DuplexStream,
        signed_lease: &[u8],
        secret: &[u8; PROOF_SECRET_BYTES],
        token: Token,
    ) -> LinkId {
        send_lease(client, signed_lease, secret).await;

        let mut admitted = [0_u8; 1];
        client.read_exact(&mut admitted).await.unwrap();
        assert_eq!(admitted[0], HANDSHAKE_ADMITTED);

        let link_req = Request::Link(token).encode();
        Frame::Control(bytes::Bytes::copy_from_slice(&link_req))
            .write(client)
            .await
            .unwrap();

        match Frame::read(client).await.unwrap() {
            Frame::Control(bytes) => match Notice::decode(bytes[0], &bytes[1..]).unwrap() {
                Notice::Linked { id, token: got } => {
                    assert_eq!(got, token);
                    id
                }
                Notice::Unlinked { .. } => panic!("expected Linked notice"),
            },
            Frame::Datagram(_) => panic!("expected control notice"),
        }
    }

    /// Verify a slow receiver that stalls until backpressure engages still receives every
    /// 1,024-byte fragment of a burst exceeding both the 64-slot stream queue and the 256 KiB
    /// pair budget with zero drops.
    #[tokio::test]
    async fn browser_relay_slow_receiver_delivers_burst_over_pair_budget_with_zero_drops() {
        let acceptor = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let issuer = BrowserLeaseIssuer::generate([1; 16], "relay.test".to_owned()).unwrap();
        let verifier = Arc::new(issuer.verifier());
        let secret = random_connection_secret().unwrap();
        let pair_token = [0x42; 16];
        let scope = BrowserAdmissionScope {
            account_id: [0x11; 16],
            session_id: [0x1a; 16],
        };
        let (_, lease_wire) = issuer
            .issue(
                scope.account_id,
                scope.session_id,
                HostId([0x22; 16]),
                pair_token,
                HostId([0x33; 16]),
                [0x44; 32],
                proof_commitment(&secret),
                60,
            )
            .unwrap();

        let mut node_peer = acceptor.attach_local_peer(HostId([0x22; 16])).unwrap();
        assert!(node_peer.link(Token(pair_token)));

        // Small duplex buffer forces the writer to stall when the receiver stops reading.
        let (mut client, mut server_carrier) = tokio::io::duplex(2 * 1024);
        let (_revoked_tx, revoked_rx) = watch::channel(false);
        let server_acceptor = acceptor.clone();
        let server_verifier = verifier.clone();
        let server_task = tokio::spawn(async move {
            server_acceptor
                .serve_browser(
                    &mut server_carrier,
                    "192.0.2.10".parse().unwrap(),
                    &server_verifier,
                    scope,
                    revoked_rx,
                    || {},
                )
                .await
        });

        let link_id = admit_and_link(&mut client, &lease_wire, &secret, Token(pair_token)).await;
        assert!(matches!(
            node_peer.recv_notice().await,
            Some(Notice::Linked { id, .. }) if id == link_id
        ));

        // 320 * 1,024 B = 320 KiB > 256 KiB pair budget and 5x the 64-slot stream queue.
        let total_frames = 320_usize;
        let sent_count = Arc::new(AtomicUsize::new(0));
        let sent_counter = Arc::clone(&sent_count);
        let sender_task = tokio::spawn(async move {
            for seq in 0..total_frames {
                let mut ciphertext = vec![0_u8; 1_024];
                let tag = u32::try_from(seq).unwrap().to_be_bytes();
                ciphertext[..4].copy_from_slice(&tag);
                assert!(
                    node_peer.send_datagram_async(link_id, &ciphertext).await,
                    "frame {seq} must forward via backpressure without dropping"
                );
                sent_counter.fetch_add(1, Ordering::Release);
            }
            node_peer
        });

        // Let the sender fill the duplex buffer and the 64-slot stream queue until backpressure
        // blocks it before the slow receiver begins draining.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(
            sent_count.load(Ordering::Acquire) < total_frames,
            "sender must block on backpressure while receiver is stalled"
        );

        for seq in 0..total_frames {
            match Frame::read(&mut client).await.unwrap() {
                Frame::Datagram(bytes) => {
                    let (got_id, body) = wire::split(&bytes).unwrap();
                    assert_eq!(got_id, link_id);
                    assert_eq!(body.len(), 1_024);
                    assert_eq!(&body[..4], &u32::try_from(seq).unwrap().to_be_bytes());
                }
                Frame::Control(_) => panic!("unexpected control frame at seq {seq}"),
            }
            if seq % 16 == 0 {
                tokio::task::yield_now().await;
            }
        }

        let _node_peer = sender_task.await.unwrap();
        assert_eq!(acceptor.stats().dropped, 0);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    /// Verify a queued send blocked on backpressure aborts immediately when its link is withdrawn
    /// and never enqueues a frame after link removal.
    #[tokio::test]
    async fn browser_relay_queued_send_does_not_outlive_link_withdrawal() {
        let acceptor = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let issuer = BrowserLeaseIssuer::generate([4; 16], "relay.test".to_owned()).unwrap();
        let verifier = Arc::new(issuer.verifier());
        let secret = random_connection_secret().unwrap();
        let pair_token = [0x43; 16];
        let scope = BrowserAdmissionScope {
            account_id: [0x14; 16],
            session_id: [0x1b; 16],
        };
        let (_, lease_wire) = issuer
            .issue(
                scope.account_id,
                scope.session_id,
                HostId([0x25; 16]),
                pair_token,
                HostId([0x36; 16]),
                [0x47; 32],
                proof_commitment(&secret),
                60,
            )
            .unwrap();

        let mut node_peer = acceptor.attach_local_peer(HostId([0x25; 16])).unwrap();
        assert!(node_peer.link(Token(pair_token)));

        let (mut client, mut server_carrier) = tokio::io::duplex(2 * 1024);
        let (_revoked_tx, revoked_rx) = watch::channel(false);
        let server_acceptor = acceptor.clone();
        let server_verifier = verifier.clone();
        let server_task = tokio::spawn(async move {
            server_acceptor
                .serve_browser(
                    &mut server_carrier,
                    "192.0.2.13".parse().unwrap(),
                    &server_verifier,
                    scope,
                    revoked_rx,
                    || {},
                )
                .await
        });

        let link_id = admit_and_link(&mut client, &lease_wire, &secret, Token(pair_token)).await;
        assert!(matches!(
            node_peer.recv_notice().await,
            Some(Notice::Linked { id, .. }) if id == link_id
        ));

        let blocked_notify = Arc::new(Notify::new());
        let blocked_signal = Arc::clone(&blocked_notify);
        let node_peer = Arc::new(node_peer);
        let sender_peer = Arc::clone(&node_peer);
        let sender_task = tokio::spawn(async move {
            let mut failed_after_unlink = false;
            for seq in 0..(stream::DATAGRAM_QUEUE * 3) {
                if seq == stream::DATAGRAM_QUEUE + 4 {
                    blocked_signal.notify_one();
                }
                let ok = sender_peer
                    .send_datagram_async(link_id, &[0xaa; 1_024])
                    .await;
                if !ok {
                    failed_after_unlink = true;
                    break;
                }
            }
            failed_after_unlink
        });

        // Wait until the sender is past the initial slots and blocked on backpressure, then unlink.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(node_peer.unlink(Token(pair_token)));

        let aborted = tokio::time::timeout(Duration::from_secs(2), sender_task)
            .await
            .expect("blocked send must abort promptly on link withdrawal")
            .unwrap();
        assert!(
            aborted,
            "send blocked on backpressure must return false when link is withdrawn"
        );

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    /// Admit one browser for `pair_token` on a 2 KiB carrier (so it stalls as soon as it stops
    /// reading); return its client end, its serving task and its link id.
    async fn stalled_capable_browser(
        acceptor: &StreamAcceptor,
        issuer: &BrowserLeaseIssuer,
        node: HostId,
        pair_token: [u8; 16],
        peer: HostId,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<Result<(), crate::browser_lease::LeaseError>>,
        LinkId,
    ) {
        let secret = random_connection_secret().unwrap();
        let scope = BrowserAdmissionScope {
            account_id: [0x17; 16],
            session_id: [0x1d; 16],
        };
        let (_, lease_wire) = issuer
            .issue(
                scope.account_id,
                scope.session_id,
                node,
                pair_token,
                peer,
                [0x48; 32],
                proof_commitment(&secret),
                60,
            )
            .unwrap();
        let verifier = Arc::new(issuer.verifier());
        let (mut client, mut server_carrier) = tokio::io::duplex(2 * 1024);
        let server_acceptor = acceptor.clone();
        let server_task = tokio::spawn(async move {
            let (_revoked_tx, revoked_rx) = watch::channel(false);
            server_acceptor
                .serve_browser(
                    &mut server_carrier,
                    "192.0.2.14".parse().unwrap(),
                    &verifier,
                    scope,
                    revoked_rx,
                    || {},
                )
                .await
        });
        let link_id = admit_and_link(&mut client, &lease_wire, &secret, Token(pair_token)).await;
        (client, server_task, link_id)
    }

    /// The node's forwarding budget units still held by queued datagrams.
    fn host_budget_in_use(acceptor: &StreamAcceptor, host: HostId) -> usize {
        acceptor.0.read().hosts.get(&host).map_or(0, |entry| {
            entry.datagrams.queued_units.load(Ordering::Acquire)
        })
    }

    /// A browser that stopped reading, whose pair its node then unlinks, is closed at once: its
    /// queued datagrams are dropped and the node's forwarding budget they held comes back, so
    /// stalled browsers cannot pile up until healthy pairs on that node starve. Before, the
    /// relay only queued `Unlinked` behind the stalled writer and the stream (and its share of
    /// the node's 4 MiB budget) lived on until the browser's socket died.
    #[tokio::test]
    async fn unlinking_a_stalled_browser_closes_it_and_releases_its_host_budget() {
        let acceptor = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let issuer = BrowserLeaseIssuer::generate([5; 16], "relay.test".to_owned()).unwrap();
        let node = HostId([0x26; 16]);
        let (stalled_token, healthy_token) = ([0x71; 16], [0x72; 16]);
        let node_peer = acceptor.attach_local_peer(node).unwrap();
        assert!(node_peer.link(Token(stalled_token)));
        assert!(node_peer.link(Token(healthy_token)));
        let (_stalled_client, stalled_task, stalled_link) =
            stalled_capable_browser(&acceptor, &issuer, node, stalled_token, HostId([0x37; 16]))
                .await;
        let (mut healthy_client, healthy_task, healthy_link) =
            stalled_capable_browser(&acceptor, &issuer, node, healthy_token, HostId([0x38; 16]))
                .await;

        // Fill the stalled browser's path until the sender blocks on its backpressure.
        let sender = node_peer.sender();
        let filler = tokio::spawn(async move {
            while sender
                .send_datagram_async(stalled_link, &[0xaa; 1_024])
                .await
            {}
        });
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(
            host_budget_in_use(&acceptor, node) > 0,
            "the stalled browser holds part of the node's budget"
        );

        assert!(node_peer.unlink(Token(stalled_token)));
        tokio::time::timeout(Duration::from_secs(2), stalled_task)
            .await
            .expect("an unlinked stalled browser is closed promptly")
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), filler)
            .await
            .expect("the blocked send ends with the link")
            .unwrap();
        assert_eq!(
            host_budget_in_use(&acceptor, node),
            0,
            "the node's budget is released"
        );

        // A healthy browser on the same node keeps flowing.
        assert!(
            node_peer
                .send_datagram_async(healthy_link, b"still flowing")
                .await
        );
        match tokio::time::timeout(Duration::from_secs(2), Frame::read(&mut healthy_client))
            .await
            .unwrap()
            .unwrap()
        {
            Frame::Datagram(bytes) => {
                let (id, body) = wire::split(&bytes).unwrap();
                assert_eq!(id, healthy_link);
                assert_eq!(body, b"still flowing");
            }
            Frame::Control(_) => panic!("expected the healthy browser's datagram"),
        }
        drop(healthy_client);
        healthy_task.await.unwrap().unwrap();
    }

    /// Verify live revocation terminates an already-admitted browser relay stream immediately.
    #[tokio::test]
    async fn browser_relay_live_revocation_closes_admitted_stream() {
        let acceptor = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let issuer = BrowserLeaseIssuer::generate([2; 16], "relay.test".to_owned()).unwrap();
        let verifier = Arc::new(issuer.verifier());
        let secret = random_connection_secret().unwrap();
        let pair_token = [0x55; 16];
        let scope = BrowserAdmissionScope {
            account_id: [0x12; 16],
            session_id: [0x1c; 16],
        };
        let (_, lease_wire) = issuer
            .issue(
                scope.account_id,
                scope.session_id,
                HostId([0x23; 16]),
                pair_token,
                HostId([0x34; 16]),
                [0x45; 32],
                proof_commitment(&secret),
                60,
            )
            .unwrap();

        let node_peer = acceptor.attach_local_peer(HostId([0x23; 16])).unwrap();
        assert!(node_peer.link(Token(pair_token)));

        let (mut client, mut server_carrier) = tokio::io::duplex(4 * 1024);
        let (revoked_tx, revoked_rx) = watch::channel(false);
        let server_acceptor = acceptor.clone();
        let server_verifier = verifier.clone();
        let server_task = tokio::spawn(async move {
            server_acceptor
                .serve_browser(
                    &mut server_carrier,
                    "192.0.2.11".parse().unwrap(),
                    &server_verifier,
                    scope,
                    revoked_rx,
                    || {},
                )
                .await
        });

        let _link_id = admit_and_link(&mut client, &lease_wire, &secret, Token(pair_token)).await;
        assert_eq!(acceptor.stats().hosts, 2);

        // Revoke the session while the relay stream is live.
        revoked_tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("revoked stream must exit promptly")
            .unwrap()
            .unwrap();
        assert_eq!(acceptor.stats().hosts, 1);
    }

    /// An entrance that learns its caller from the lease asks `admit` with the lease's own scope,
    /// only after the lease verified; a scope it refuses never reaches the relay table, one it
    /// admits links as usual, and a forged lease never reaches `admit` at all.
    #[tokio::test]
    async fn browser_relay_admitting_decides_from_the_verified_lease_scope() {
        let acceptor = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let issuer = BrowserLeaseIssuer::generate([4; 16], "relay.test".to_owned()).unwrap();
        let verifier = Arc::new(issuer.verifier());
        let leased = BrowserAdmissionScope {
            account_id: [0x14; 16],
            session_id: [0x1e; 16],
        };
        let node = acceptor.attach_local_peer(HostId([0x25; 16])).unwrap();
        for (answer, pair_token) in [(false, [0x67; 16]), (true, [0x68; 16])] {
            let secret = random_connection_secret().unwrap();
            assert!(node.link(Token(pair_token)));
            let (_, lease_wire) = issuer
                .issue(
                    leased.account_id,
                    leased.session_id,
                    HostId([0x25; 16]),
                    pair_token,
                    HostId([0x36; 16]),
                    [0x47; 32],
                    proof_commitment(&secret),
                    60,
                )
                .unwrap();
            let (mut client, mut server_carrier) = tokio::io::duplex(4 * 1024);
            let (_revoked_tx, revoked_rx) = watch::channel(false);
            let (seen_tx, seen_rx) = std::sync::mpsc::sync_channel(1);
            let server_acceptor = acceptor.clone();
            let server_verifier = verifier.clone();
            let server_task = tokio::spawn(async move {
                server_acceptor
                    .serve_browser_admitting(
                        &mut server_carrier,
                        "192.0.2.13".parse().unwrap(),
                        &server_verifier,
                        move |scope| {
                            seen_tx.send(scope).unwrap();
                            std::future::ready(answer)
                        },
                        revoked_rx,
                        || {},
                    )
                    .await
            });
            if answer {
                admit_and_link(&mut client, &lease_wire, &secret, Token(pair_token)).await;
                drop(client);
                server_task.await.unwrap().unwrap();
            } else {
                send_lease(&mut client, &lease_wire, &secret).await;
                assert_eq!(
                    server_task.await.unwrap(),
                    Err(crate::browser_lease::LeaseError::ScopeMismatch)
                );
            }
            assert_eq!(seen_rx.recv().unwrap(), leased);
        }

        // A lease from another signer fails verification before `admit` is ever asked.
        let stranger = BrowserLeaseIssuer::generate([5; 16], "relay.test".to_owned()).unwrap();
        let secret = random_connection_secret().unwrap();
        let (_, forged) = stranger
            .issue(
                leased.account_id,
                leased.session_id,
                HostId([0x25; 16]),
                [0x69; 16],
                HostId([0x36; 16]),
                [0x47; 32],
                proof_commitment(&secret),
                60,
            )
            .unwrap();
        let (mut client, mut server_carrier) = tokio::io::duplex(4 * 1024);
        let (_revoked_tx, revoked_rx) = watch::channel(false);
        let server_acceptor = acceptor.clone();
        let server_task = tokio::spawn(async move {
            server_acceptor
                .serve_browser_admitting(
                    &mut server_carrier,
                    "192.0.2.13".parse().unwrap(),
                    &verifier,
                    |_| -> std::future::Ready<bool> {
                        panic!("an unverified lease reached admission")
                    },
                    revoked_rx,
                    || {},
                )
                .await
        });
        send_lease(&mut client, &forged, &secret).await;
        assert!(server_task.await.unwrap().is_err());
    }

    /// Verify the relay enforces `account_id`, `session_id`, `target_host_id`, and `pair_token` binding.
    #[tokio::test]
    async fn browser_relay_refuses_mismatched_account_session_target_and_pair_token() {
        let acceptor = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let issuer = BrowserLeaseIssuer::generate([3; 16], "relay.test".to_owned()).unwrap();
        let verifier = Arc::new(issuer.verifier());
        let secret = random_connection_secret().unwrap();
        let bound_token = [0x66; 16];
        let wrong_token = [0x77; 16];
        let real_scope = BrowserAdmissionScope {
            account_id: [0x13; 16],
            session_id: [0x1d; 16],
        };
        let wrong_account_scope = BrowserAdmissionScope {
            account_id: [0x99; 16],
            session_id: real_scope.session_id,
        };
        let wrong_session_scope = BrowserAdmissionScope {
            account_id: real_scope.account_id,
            session_id: [0x88; 16],
        };

        // 1. Mismatched account_id is refused with ScopeMismatch.
        {
            let (_, lease_wire) = issuer
                .issue(
                    real_scope.account_id,
                    real_scope.session_id,
                    HostId([0x24; 16]),
                    bound_token,
                    HostId([0x35; 16]),
                    [0x46; 32],
                    proof_commitment(&secret),
                    60,
                )
                .unwrap();
            let (mut client, mut server_carrier) = tokio::io::duplex(4 * 1024);
            let (_revoked_tx, revoked_rx) = watch::channel(false);
            let server_acceptor = acceptor.clone();
            let server_verifier = verifier.clone();
            let server_task = tokio::spawn(async move {
                server_acceptor
                    .serve_browser(
                        &mut server_carrier,
                        "192.0.2.12".parse().unwrap(),
                        &server_verifier,
                        wrong_account_scope,
                        revoked_rx,
                        || {},
                    )
                    .await
            });
            send_lease(&mut client, &lease_wire, &secret).await;
            assert_eq!(
                server_task.await.unwrap(),
                Err(crate::browser_lease::LeaseError::ScopeMismatch)
            );
        }

        // 2. Mismatched session_id is refused with ScopeMismatch.
        {
            let (_, lease_wire) = issuer
                .issue(
                    real_scope.account_id,
                    real_scope.session_id,
                    HostId([0x24; 16]),
                    bound_token,
                    HostId([0x35; 16]),
                    [0x46; 32],
                    proof_commitment(&secret),
                    60,
                )
                .unwrap();
            let (mut client, mut server_carrier) = tokio::io::duplex(4 * 1024);
            let (_revoked_tx, revoked_rx) = watch::channel(false);
            let server_acceptor = acceptor.clone();
            let server_verifier = verifier.clone();
            let server_task = tokio::spawn(async move {
                server_acceptor
                    .serve_browser(
                        &mut server_carrier,
                        "192.0.2.12".parse().unwrap(),
                        &server_verifier,
                        wrong_session_scope,
                        revoked_rx,
                        || {},
                    )
                    .await
            });
            send_lease(&mut client, &lease_wire, &secret).await;
            assert_eq!(
                server_task.await.unwrap(),
                Err(crate::browser_lease::LeaseError::ScopeMismatch)
            );
        }

        // 3. Wrong target host requesting bound_token cannot link with the browser, and requesting
        // a different pair_token closes the stream.
        {
            let wrong_target = acceptor.attach_local_peer(HostId([0xfe; 16])).unwrap();
            assert!(wrong_target.link(Token(bound_token)));

            let (_, lease_wire) = issuer
                .issue(
                    real_scope.account_id,
                    real_scope.session_id,
                    HostId([0x24; 16]),
                    bound_token,
                    HostId([0x35; 16]),
                    [0x46; 32],
                    proof_commitment(&secret),
                    60,
                )
                .unwrap();

            let (mut client, mut server_carrier) = tokio::io::duplex(4 * 1024);
            let (_revoked_tx, revoked_rx) = watch::channel(false);
            let server_acceptor = acceptor.clone();
            let server_verifier = verifier.clone();
            let server_task = tokio::spawn(async move {
                server_acceptor
                    .serve_browser(
                        &mut server_carrier,
                        "192.0.2.12".parse().unwrap(),
                        &server_verifier,
                        real_scope,
                        revoked_rx,
                        || {},
                    )
                    .await
            });

            send_lease(&mut client, &lease_wire, &secret).await;
            let mut admitted = [0_u8; 1];
            client.read_exact(&mut admitted).await.unwrap();
            assert_eq!(admitted[0], HANDSHAKE_ADMITTED);

            // Linking bound_token must NOT link with wrong_target (0xfe != expected 0x24).
            let ok_link = Request::Link(Token(bound_token)).encode();
            Frame::Control(bytes::Bytes::copy_from_slice(&ok_link))
                .write(&mut client)
                .await
                .unwrap();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(acceptor.stats().links, 0);

            // Requesting a different pair token must close the stream without forming a link.
            let bad_link = Request::Link(Token(wrong_token)).encode();
            Frame::Control(bytes::Bytes::copy_from_slice(&bad_link))
                .write(&mut client)
                .await
                .unwrap();

            tokio::time::timeout(Duration::from_secs(2), server_task)
                .await
                .expect("mismatched pair token must terminate stream")
                .unwrap()
                .unwrap();
            assert_eq!(acceptor.stats().links, 0);
        }
    }
}

/// Relays that take turns on one handed socket (D436, #892 plan r10): a stopping relay
/// never touches the socket again, so the next one gets every datagram.
#[cfg(all(test, feature = "test-support"))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod shared_socket_tests {
    use super::*;
    use crate::testing::{Authority, Purpose};

    /// The seed of the probe key both relays know, so either could answer a probe.
    const SEED: u8 = 7;

    /// Start a relay on a fresh clone of `master`, the way the node does for each role.
    fn relay_on(master: &std::net::UdpSocket, ca: &mut Authority) -> Relay {
        let relay = Relay::start_on(
            master.try_clone().unwrap(),
            ca.issue(Purpose::Relay("relay.mesh.test")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let key = probe::ProbeKey::from_material(&[SEED; 40]);
        relay
            .shared
            .probes
            .write()
            .unwrap()
            .insert(key.session(), key);
        relay
    }

    /// Send `count` signed probes to `relay`, one at a time, and wait for each answer. Each
    /// answer proves that some relay read the probe; the counters say which one.
    async fn probe(client: &tokio::net::UdpSocket, relay: SocketAddr, count: usize) {
        let key = probe::ProbeKey::from_material(&[SEED; 40]);
        for _ in 0..count {
            let transaction = probe::transaction().unwrap();
            client
                .send_to(&key.request(transaction), relay)
                .await
                .unwrap();
            let mut reply = [0; probe::LEN];
            let (length, from) =
                tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut reply))
                    .await
                    .expect("a relay answers every probe")
                    .unwrap();
            assert_eq!(from, relay);
            assert_eq!(
                key.reply(&reply[..length]).map(|(answered, _)| answered),
                Some(transaction)
            );
        }
    }

    /// A rebuild while the old relay's driver is still alive, both during its close and after
    /// close returned (past the 1 s `wait_idle` cap): every probe reaches the new relay and
    /// none the old one.
    #[tokio::test]
    async fn relay_fence_rebuild_delivers_every_datagram_to_the_new_relay() {
        let mut ca = Authority::new();
        let master = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = master.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let old = relay_on(&master, &mut ca);
        probe(&client, address, 1).await;
        assert_eq!(
            old.stats().probes_answered,
            1,
            "the first relay serves alone"
        );

        // The order `set_role` uses: fence, close in the background, start the next relay.
        // The extra endpoint handle keeps the old driver running for as long as the test.
        let old_endpoint = old.endpoint.clone();
        let old_shared = old.shared.clone();
        old.close_streams();
        let closing = tokio::spawn(old.close());
        let new = relay_on(&master, &mut ca);

        probe(&client, address, 16).await;
        closing.await.unwrap();
        probe(&client, address, 16).await;

        assert_eq!(new.stats().probes_answered, 32);
        assert_eq!(
            old_shared.counters.probes_answered.load(Ordering::Relaxed),
            1,
            "the old relay never read the shared socket after it was fenced"
        );
        drop(old_endpoint);
    }

    /// A relay that bound its own socket is never fenced: stopping it does not change what
    /// its socket does, so its close frames still go out.
    #[tokio::test]
    async fn relay_fence_spares_a_socket_the_relay_bound_itself() {
        let mut ca = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            ca.issue(Purpose::Relay("relay.mesh.test")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let socket = ProbeSocket {
            inner: runtime
                .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
                .unwrap(),
            shared: relay.shared.clone(),
            fenced: false,
        };
        relay.close_streams();
        assert!(!socket.retired());
        let fenced = ProbeSocket {
            fenced: true,
            ..socket
        };
        assert!(fenced.retired());
    }
}

/// Test the service sink and report backpressure over real relay handshakes.
#[cfg(all(test, feature = "test-support"))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
#[path = "relay_refusal_tests.rs"]
mod relay_refusal_tests;
