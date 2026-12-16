//! Routes a TCP connection on port 443 to a local service by the name in its `ClientHello`, and passes its bytes
//! through without decrypting them (#1124, D551 E1 and E2; D537, D477).
//!
//! # What happens to one connection
//!
//! 1. **Admit.** [`Router::admit`] takes two slots before any byte is read, each from a process-wide count and from
//!    the client network's share (its IPv4 address, or its IPv6 /64): a peeking slot ([`Limits::peeking`],
//!    [`Limits::peeking_per_source`]), held until the hello is replayed, and a connection slot ([`Limits::active`],
//!    [`Limits::active_per_source`]), held until the splice ends. A full count refuses at once. The per-network
//!    share comes first in spirit (ENGINEERING P1): one network cannot take every slot, and the global count is the
//!    backstop that keeps the process below its file descriptor limit.
//! 2. **Peek.** [`Admission::open`] reads the client's first bytes into a pooled buffer and asks
//!    [`client_hello::peek`] for the hello, reading more while it says [`Peek::NeedMore`]. The whole read runs under
//!    one deadline ([`Limits::peek_deadline`]), so a client that drips bytes cannot keep its slot.
//! 3. **Pick.** The [`Routes`] table answers: a hello for a listed name whose only offered protocol is `acme-tls/1`
//!    goes to the server's certificate challenge responder (D551 E2); any other hello for a listed name goes to that
//!    name's service; anything else (no name, an unknown name, with or without `acme-tls/1`) takes the table's
//!    [`Fallback`].
//! 4. **Connect and replay.** The edge connects to the chosen local address and writes the bytes it already read,
//!    straight from the buffer it read them into (no copy of the hello), then returns the buffer and the slot.
//! 5. **Splice.** [`Handoff::splice`] copies both directions until both are done. An end of stream on one side is
//!    passed on as a write shutdown to the other, and the other direction keeps flowing (half-close).
//!
//! Every refusal is logged once at debug level, where it is decided, with the rule that refused it and at most the
//! requested name (which the parser has already checked is a plain DNS host name). No client address and no other
//! client bytes are logged. At info level the edge writes at most one summary per [`Limits::refusal_summary_every`]
//! while refusals happen: counts per reason, nothing a client chose, so a flood of refused connections cannot flood
//! the log.
//!
//! # Not yet
//!
//! This router is not started by `server init` or by the server's default startup; later slices wire it in. It
//! passes bytes through, so the service sees the edge's loopback address, not the client's. Handing the accepted
//! socket itself to the local service (so the service sees the real client address, D436) is the planned path for
//! the server and the relay; passing bytes through stays for a service that cannot take a socket. Certificates are
//! not obtained here: the ACME library is still the owner's choice (#1124, E4).

use super::client_hello::{self, ClientHello, MAX_PEEK, Malformed, Peek, Scratch};
use socket2::{SockRef, TcpKeepalive};
use std::{
    cmp::Ordering,
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering as AtomicOrdering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
    time::{timeout, timeout_at},
};

/// How long a new connection has to deliver its whole `ClientHello`, counted from when the edge starts reading.
///
/// A real client sends its hello in its first flight, right after the TCP handshake, so it normally arrives within
/// one round trip. Five seconds still covers a lost first segment and a lost retry (TCP's first retransmission waits
/// 1 s and the second 2 s more, RFC 6298) on a slow mobile link. It is also the longest a client that sends nothing,
/// or drips one byte at a time, can hold a peeking slot: the deadline is for the whole read, not per read.
pub const PEEK_DEADLINE: Duration = Duration::from_secs(5);

/// How long the edge waits to connect to a local service and replay the hello's bytes into it.
///
/// The service runs on the same computer, so a connect normally takes microseconds. A service that has not accepted
/// in two seconds is stuck or overloaded, and the client is better served by a closed connection it can retry than
/// by a slot the edge holds for it.
pub const CONNECT_DEADLINE: Duration = Duration::from_secs(2);

/// How long the second direction of a spliced connection may go without moving a byte once the first has ended.
///
/// When one side ends its stream, the edge passes the end on and waits for the other side to end too. A peer that
/// never does (a client that stops reading and never closes, after its service gave up on it) would otherwise hold
/// its connection slot and two descriptors forever. The deadline counts silence, not total time: it starts again
/// whenever bytes move in the remaining direction, so a long download after the client half-closed its upload keeps
/// going while it progresses. Ten seconds without a single byte is far longer than any honest pause in a stream
/// that is still in use.
pub const DRAIN_DEADLINE: Duration = Duration::from_secs(10);

/// How long a client connection may sit idle before the kernel starts probing whether its device is still there.
///
/// Probes cost nothing while traffic flows. A device that vanished (powered off, moved networks) without closing is
/// found after this plus a few probe intervals, instead of holding its slot until the drain or the service gives up.
pub const KEEPALIVE_IDLE: Duration = Duration::from_mins(1);

/// The time between two keepalive probes once [`KEEPALIVE_IDLE`] has passed.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// The keepalive settings for accepted client connections; the probe count stays the system's.
const KEEPALIVE: TcpKeepalive = TcpKeepalive::new()
    .with_time(KEEPALIVE_IDLE)
    .with_interval(KEEPALIVE_INTERVAL);

/// How many connections may be in the peek stage at once, from all clients together.
///
/// Each peeking connection holds one pooled buffer pair (2 x [`MAX_PEEK`], about 32 KiB), so this caps the edge's
/// peek memory at about 8 MiB. A connection leaves the peek stage within [`PEEK_DEADLINE`] plus
/// [`CONNECT_DEADLINE`], so the pool turns over at least 36 times a minute even when every slot is held as long as
/// possible.
pub const MAX_PEEKING: usize = 256;

/// How many of the [`MAX_PEEKING`] slots one client network (an IPv4 address or an IPv6 /64) may hold at once.
///
/// A browser opens a handful of parallel connections to one name; 16 leaves room for several browsers behind one
/// home router, while one network can never hold more than a sixteenth of the pool.
pub const MAX_PEEKING_PER_SOURCE: usize = 16;

/// How many connections the edge holds at once, from admission until both directions of the splice have ended.
///
/// Each one costs two file descriptors, two 8 KiB copy buffers and one task, so 4,096 connections hold at most
/// 8,192 descriptors and 64 MiB of buffers. That sits well below a service's usual descriptor limit, so the edge
/// refuses new connections before the process runs out of descriptors (and stops accepting altogether). Without
/// this cap, connections that finished their peek were held by nothing but the client's patience.
pub const MAX_ACTIVE: usize = 4096;

/// How many of the [`MAX_ACTIVE`] connections one client network (an IPv4 address or an IPv6 /64) may hold at once.
///
/// A browser keeps about six connections per site and a page may use several sites; 64 leaves room for a few busy
/// devices behind one home router, while one network can never hold more than a sixty-fourth of the edge.
pub const MAX_ACTIVE_PER_SOURCE: usize = 64;

/// The shortest time between two info-level summaries of refused connections.
///
/// Each refusal is a debug line; the summary is what an operator normally sees. A minute is often enough to notice
/// a flood or a misrouted name while it happens, and rare enough that a flood adds about one line a minute.
pub const REFUSAL_SUMMARY_EVERY: Duration = Duration::from_mins(1);

/// How long the accept loop pauses after the process ran short of descriptors or memory, before accepting again.
///
/// Retrying at once would spin on the same error; a tenth of a second lets closing connections give back what the
/// next accept needs, and still accepts again quickly once they have.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The shortest time between two warnings about accept failures. Failures in between are counted into the next.
pub const ACCEPT_WARN_EVERY: Duration = Duration::from_mins(1);

/// The ALPN protocol of the ACME TLS-ALPN-01 challenge (RFC 8737). The certificate authority offers it alone.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// The bounds a [`Router`] enforces. [`Limits::default`] gives the shipped values; tests shrink them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections in the peek stage at once, from all clients ([`MAX_PEEKING`]). At least 1.
    pub peeking: usize,
    /// Connections in the peek stage at once from one client network ([`MAX_PEEKING_PER_SOURCE`]). At least 1.
    pub peeking_per_source: usize,
    /// Connections held at once, peeking or spliced, from all clients ([`MAX_ACTIVE`]). At least 1.
    pub active: usize,
    /// Connections held at once from one client network ([`MAX_ACTIVE_PER_SOURCE`]). At least 1.
    pub active_per_source: usize,
    /// The deadline for the whole `ClientHello` ([`PEEK_DEADLINE`]).
    pub peek_deadline: Duration,
    /// The deadline for connecting to the service and replaying the hello ([`CONNECT_DEADLINE`]).
    pub connect_deadline: Duration,
    /// The shortest time between two refusal summaries ([`REFUSAL_SUMMARY_EVERY`]).
    pub refusal_summary_every: Duration,
    /// How long the second direction of a splice may go without moving a byte once the first has ended
    /// ([`DRAIN_DEADLINE`]).
    pub drain_deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            peeking: MAX_PEEKING,
            peeking_per_source: MAX_PEEKING_PER_SOURCE,
            active: MAX_ACTIVE,
            active_per_source: MAX_ACTIVE_PER_SOURCE,
            peek_deadline: PEEK_DEADLINE,
            connect_deadline: CONNECT_DEADLINE,
            refusal_summary_every: REFUSAL_SUMMARY_EVERY,
            drain_deadline: DRAIN_DEADLINE,
        }
    }
}

/// What the edge does with a connection that names no known site: no name at all (clients send none for an IP
/// address) or a name that is not in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// Close the connection. Right when nothing on this computer should answer for unknown names.
    Refuse,
    /// Pass it to this address, normally the server's own listener, so that a client that reaches the computer by
    /// its IP address still gets the server's answer.
    To(SocketAddr),
}

/// Which rule of the [`Routes`] table chose a destination. Logs and tests name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// The hello offered only `acme-tls/1`: the certificate challenge goes to the server.
    Challenge,
    /// The name matched a table entry.
    Name,
    /// No name, or an unknown one, and the fallback is an address.
    Fallback,
}

/// A destination the [`Routes`] table chose for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// The rule that chose it.
    pub rule: Rule,
    /// The local address the connection is passed to.
    pub to: SocketAddr,
}

/// Why a [`Routes`] table was not built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutesError {
    /// A name breaks the host name rules the `ClientHello` reader applies (letters, digits and `-` in labels of 1 to
    /// 63 bytes, no dash at either end of a label, single dots, no final dot, at most 253 bytes, not an address), so
    /// no hello the edge accepts could ever carry it.
    BadName(String),
    /// Two entries have the same name, compared without regard to letter case.
    Duplicate(String),
}

impl std::fmt::Display for RoutesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadName(name) => write!(f, "edge route name {name:?} is not a DNS host name"),
            Self::Duplicate(name) => write!(f, "edge route name {name:?} is listed twice"),
        }
    }
}

impl std::error::Error for RoutesError {}

/// The edge's routing table. It is built once and never changes; a new table means a new [`Router`].
#[derive(Debug, Clone)]
pub struct Routes {
    /// Exact names and their services, sorted by [`cmp_name`] so a lookup is a binary search with no allocation.
    names: Box<[(Box<str>, SocketAddr)]>,
    /// Where the certificate challenge (`acme-tls/1` alone, for a listed name) goes: the server's responder.
    ///
    /// Security invariant: whatever listens here must refuse every handshake that does not answer a challenge it
    /// has in progress. The edge only narrows who can reach it to clients naming a listed site; it cannot tell a
    /// certificate authority from anyone else who offers `acme-tls/1`.
    challenge: SocketAddr,
    /// What happens to no name or an unknown name.
    fallback: Fallback,
}

impl Routes {
    /// Builds a table from exact names and their local addresses, the server's challenge address and the fallback.
    ///
    /// Names are matched exactly, ignoring ASCII letter case; there are no wildcards and no suffix matches, so a
    /// name routes only where it is listed. `challenge` receives `acme-tls/1` hellos for listed names only, and must
    /// refuse any handshake that is not one of its own challenges in progress (see the field's invariant).
    ///
    /// # Errors
    ///
    /// [`RoutesError::BadName`] for a name no client could send, [`RoutesError::Duplicate`] for a name listed twice.
    pub fn new<N: Into<Box<str>>>(
        names: impl IntoIterator<Item = (N, SocketAddr)>,
        challenge: SocketAddr,
        fallback: Fallback,
    ) -> Result<Self, RoutesError> {
        let mut names: Vec<(Box<str>, SocketAddr)> = names
            .into_iter()
            .map(|(name, to)| (name.into(), to))
            .collect();
        if let Some((name, _)) = names
            .iter()
            .find(|(name, _)| !client_hello::is_host_name(name))
        {
            return Err(RoutesError::BadName(name.to_string()));
        }
        names.sort_by(|a, b| cmp_name(&a.0, &b.0));
        for pair in names.windows(2) {
            if let [(first, _), (second, _)] = pair
                && cmp_name(first, second) == Ordering::Equal
            {
                // The sort is stable, so `second` is the later entry as the operator wrote it.
                return Err(RoutesError::Duplicate(second.to_string()));
            }
        }
        Ok(Self {
            names: names.into_boxed_slice(),
            challenge,
            fallback,
        })
    }

    /// Picks the destination for a parsed hello, or `None` when the fallback refuses it.
    ///
    /// A listed name decides first. The certificate authority sends the name it validates, which is a listed name,
    /// and offers only `acme-tls/1`: that hello goes to the server's responder, not to the name's service. A hello
    /// offering `acme-tls/1` without a listed name is treated like any other unknown hello, so it cannot reach the
    /// responder past a refusing fallback.
    #[must_use]
    pub fn pick(&self, hello: &ClientHello<'_>) -> Option<Route> {
        if let Some(to) = hello.server_name.and_then(|name| self.lookup(name)) {
            if hello.alpn.is_only(ACME_TLS_ALPN) {
                return Some(Route {
                    rule: Rule::Challenge,
                    to: self.challenge,
                });
            }
            return Some(Route {
                rule: Rule::Name,
                to,
            });
        }
        let Fallback::To(to) = self.fallback else {
            return None;
        };
        Some(Route {
            rule: Rule::Fallback,
            to,
        })
    }

    /// The service listed for `name`, compared without letter case, found by binary search with no allocation.
    fn lookup(&self, name: &str) -> Option<SocketAddr> {
        let found = self
            .names
            .binary_search_by(|(entry, _)| cmp_name(entry, name))
            .ok()?;
        self.names.get(found).map(|&(_, to)| to)
    }
}

/// Orders two names as if both were lower case, without building a lower-case copy.
fn cmp_name(a: &str, b: &str) -> Ordering {
    a.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(b.bytes().map(|byte| byte.to_ascii_lowercase()))
}

/// Why the edge closed a connection instead of passing it on. Each refusal is logged once where it is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Every peeking slot was taken ([`Limits::peeking`]).
    Busy,
    /// The client's network already held its share of peeking slots ([`Limits::peeking_per_source`]).
    SourceBusy,
    /// The edge already held as many connections as it may ([`Limits::active`]).
    ActiveBusy,
    /// The client's network already held its share of connections ([`Limits::active_per_source`]).
    ActiveSourceBusy,
    /// The whole `ClientHello` did not arrive within [`Limits::peek_deadline`].
    Deadline,
    /// The client ended its stream before its `ClientHello` was complete.
    Closed,
    /// Reading from the client failed (for example a reset).
    ReadFailed,
    /// The stream does not start with TLS.
    NotTls,
    /// The stream starts like TLS but its `ClientHello` breaks a rule.
    Malformed(Malformed),
    /// No name or an unknown name, and the fallback refuses.
    NoRoute,
    /// Connecting to the local service, or replaying the hello into it, failed (for example nothing listens).
    ServiceUnreachable,
    /// The local service did not take the connection and its replayed bytes within [`Limits::connect_deadline`].
    ServiceTimedOut,
}

impl Refused {
    /// A short, stable reason for logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "every peeking slot is taken",
            Self::SourceBusy => "this network holds its share of peeking slots",
            Self::ActiveBusy => "every connection slot is taken",
            Self::ActiveSourceBusy => "this network holds its share of connections",
            Self::Deadline => "client hello deadline passed",
            Self::Closed => "client closed before its hello was complete",
            Self::ReadFailed => "reading the client hello failed",
            Self::NotTls => "not tls",
            Self::Malformed(reason) => reason.as_str(),
            Self::NoRoute => "no route for this name",
            Self::ServiceUnreachable => "local service unreachable",
            Self::ServiceTimedOut => "local service did not answer in time",
        }
    }

    /// How many kinds of refusal the summary counts apart. Every rule of the `ClientHello` reader counts as one
    /// kind, `malformed`.
    const KINDS: usize = 12;

    /// The summary's name for each kind, in [`Refused::kind`] order.
    const KIND_NAMES: [&'static str; Self::KINDS] = [
        "busy",
        "source_busy",
        "deadline",
        "closed",
        "read_failed",
        "not_tls",
        "malformed",
        "no_route",
        "service_unreachable",
        "service_timed_out",
        "active_busy",
        "active_source_busy",
    ];

    /// This refusal's place in [`Refused::KIND_NAMES`] and in the counters.
    fn kind(self) -> usize {
        match self {
            Self::Busy => 0,
            Self::SourceBusy => 1,
            Self::Deadline => 2,
            Self::Closed => 3,
            Self::ReadFailed => 4,
            Self::NotTls => 5,
            Self::Malformed(_) => 6,
            Self::NoRoute => 7,
            Self::ServiceUnreachable => 8,
            Self::ServiceTimedOut => 9,
            Self::ActiveBusy => 10,
            Self::ActiveSourceBusy => 11,
        }
    }
}

/// Refusal counts per kind, written as `busy=3 not_tls=1` with the kinds that are zero left out.
struct RefusalCounts([u64; Refused::KINDS]);

impl std::fmt::Display for RefusalCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut first = true;
        for (name, count) in Refused::KIND_NAMES.iter().zip(self.0) {
            if count == 0 {
                continue;
            }
            if !first {
                f.write_str(" ")?;
            }
            first = false;
            write!(f, "{name}={count}")?;
        }
        Ok(())
    }
}

/// The edge's refusal log: one debug line per refusal, and at most one info summary per period.
struct RefusalLog {
    /// Refusals per kind since the last summary.
    counts: [AtomicU64; Refused::KINDS],
    /// When the last summary was written; `None` before the first, so the first refusal is summarised at once.
    last_summary: Mutex<Option<Instant>>,
    /// The shortest time between two summaries.
    every: Duration,
}

impl RefusalLog {
    /// An empty log that summarises at most once per `every`.
    fn new(every: Duration) -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
            last_summary: Mutex::new(None),
            every,
        }
    }

    /// Records one refusal, decided where this is called. `name` is the requested name when there was one; it has
    /// passed the `ClientHello` reader's host name check, so it holds only letters, digits, `-` and `.`.
    ///
    /// Returns the counts it summarised, when this call wrote the summary (see [`RefusalLog::summarise`]).
    fn note(&self, refused: Refused, name: Option<&str>) -> Option<[u64; Refused::KINDS]> {
        tracing::debug!(
            reason = refused.as_str(),
            name = name.unwrap_or("-"),
            "edge refused a connection"
        );
        if let Some(count) = self.counts.get(refused.kind()) {
            count.fetch_add(1, AtomicOrdering::Relaxed);
        }
        self.summarise()
    }

    /// Writes the summary when the period allows and some refusal was counted since the last one, and returns the
    /// counts it wrote. When another connection is checking the period at the same moment, this one leaves the
    /// summary to it rather than wait.
    ///
    /// The counters are taken while the period lock is held, and a summary with nothing in it is neither written
    /// nor stamped: another connection's summary may already have taken this refusal's count (always possible with
    /// a zero period, and after a long stall with any period), and an empty line would tell the operator nothing.
    fn summarise(&self) -> Option<[u64; Refused::KINDS]> {
        let now = Instant::now();
        let Ok(mut last) = self.last_summary.try_lock() else {
            return None;
        };
        if last.is_some_and(|at| now.saturating_duration_since(at) < self.every) {
            return None;
        }
        let taken: [u64; Refused::KINDS] = std::array::from_fn(|kind| {
            self.counts
                .get(kind)
                .map_or(0, |count| count.swap(0, AtomicOrdering::Relaxed))
        });
        if taken.iter().all(|&count| count == 0) {
            return None;
        }
        *last = Some(now);
        drop(last);
        tracing::info!(
            refusals = %RefusalCounts(taken),
            "edge refused connections since the last summary"
        );
        Some(taken)
    }
}

/// What the accept loop does after a failed accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptFailure {
    /// One connection's own trouble (aborted or reset before it was accepted, or, on Linux, a network error that
    /// accept passes on from the pending connection), or an interrupted call: accept the next connection at once.
    /// Pausing here would let any client slow the loop down by aborting connections.
    Retry,
    /// The process is out of descriptors (its own or the system's), socket buffers or memory: warn (at most once per
    /// [`ACCEPT_WARN_EVERY`]), pause for [`ACCEPT_BACKOFF`] and accept again. The loop never ends for these.
    Pause,
    /// Anything else means the listener itself is broken: the loop ends with the error.
    Fatal,
}

impl AcceptFailure {
    /// Sorts an accept error into what the loop does next.
    fn of(error: &io::Error) -> Self {
        if matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::Interrupted
        ) || pending_connection_error(error)
        {
            return Self::Retry;
        }
        let short = error.kind() == io::ErrorKind::OutOfMemory
            || matches!(
                error.raw_os_error(),
                Some(
                    nix::libc::EMFILE | nix::libc::ENFILE | nix::libc::ENOBUFS | nix::libc::ENOMEM
                )
            );
        if short { Self::Pause } else { Self::Fatal }
    }
}

/// Whether `error` is one Linux's accept passes on from the pending connection or the network under it, on a
/// listener that is still healthy: accept(2) says to treat these like a try-again and accept the next connection.
///
/// The constants come through `nix`, which is a direct dependency and re-exports the C library's values for the
/// target; no number is written here by hand.
#[cfg(target_os = "linux")]
fn pending_connection_error(error: &io::Error) -> bool {
    use nix::libc;
    matches!(
        error.raw_os_error(),
        Some(
            libc::EPROTO
                | libc::ENETDOWN
                | libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::EHOSTDOWN
                | libc::ENOPROTOOPT
                | libc::EOPNOTSUPP
                | libc::ENONET
                | libc::ETIMEDOUT
                | libc::EPERM
        )
    )
}

/// Other systems' accept does not pass on the pending connection's network errors, so none count here.
#[cfg(not(target_os = "linux"))]
fn pending_connection_error(_error: &io::Error) -> bool {
    false
}

/// Counts accept failures and warns about them at most once per period.
struct AcceptLog {
    /// Failures since the last warning.
    failures: AtomicU64,
    /// When the last warning was written; `None` before the first, so the first failure is reported at once.
    last_warning: Mutex<Option<Instant>>,
    /// The shortest time between two warnings.
    every: Duration,
}

impl AcceptLog {
    /// An empty log that warns at most once per `every`.
    fn new(every: Duration) -> Self {
        Self {
            failures: AtomicU64::new(0),
            last_warning: Mutex::new(None),
            every,
        }
    }

    /// Counts one failure and warns when the period allows (see [`AcceptLog::warn`]). Returns how many failures the
    /// warning reported, when this call wrote one.
    fn note(&self, error: &io::Error) -> Option<u64> {
        self.failures.fetch_add(1, AtomicOrdering::Relaxed);
        self.warn(error)
    }

    /// Warns about `error` with every failure since the last warning, when the period allows and there was one.
    ///
    /// The count is taken while the period lock is held, and a warning that would report no failure is neither
    /// written nor stamped: another call may already have reported this failure (after a stall longer than the
    /// period), and `failures=0` would only mislead.
    fn warn(&self, error: &io::Error) -> Option<u64> {
        let now = Instant::now();
        let Ok(mut last) = self.last_warning.try_lock() else {
            return None;
        };
        if last.is_some_and(|at| now.saturating_duration_since(at) < self.every) {
            return None;
        }
        let failures = self.failures.swap(0, AtomicOrdering::Relaxed);
        if failures == 0 {
            return None;
        }
        *last = Some(now);
        drop(last);
        tracing::warn!(
            error = %error,
            failures,
            "edge could not accept connections; pausing before accepting again"
        );
        Some(failures)
    }
}

/// The client network a peeking slot is counted against: an IPv4 address, or the /64 of an IPv6 address (one
/// subscriber usually holds a whole /64). An IPv4 address mapped into IPv6 counts as the IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    /// An IPv4 address.
    V4(u32),
    /// The top 64 bits of an IPv6 address.
    V6(u64),
}

impl Source {
    /// The network `ip` is counted in.
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(u32::from(v4)),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
                || Self::V6(u64::try_from(u128::from(v6) >> 64).unwrap_or(u64::MAX)),
                |v4| Self::V4(u32::from(v4)),
            ),
        }
    }
}

/// The two buffers one peeking connection needs: what it read from the client, and the parser's reassembly room.
struct Buffers {
    /// The client's first bytes, up to [`MAX_PEEK`]. These exact bytes are replayed into the service.
    input: Box<[u8]>,
    /// The parser's room for a hello split over several records.
    scratch: Scratch,
    /// How many times [`read_hello`] asked the parser (tests check it waits for the bytes the parser asked for).
    #[cfg(test)]
    peeks: usize,
}

impl Buffers {
    /// Allocates both buffers.
    fn new() -> Self {
        Self {
            input: vec![0; MAX_PEEK].into_boxed_slice(),
            scratch: Scratch::new(),
            #[cfg(test)]
            peeks: 0,
        }
    }
}

/// Which of a [`Router`]'s two kinds of slot a [`Slot`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pool {
    /// A connection still reading its `ClientHello` and connecting to its service.
    Peeking,
    /// A connection the edge holds at all, from admission until its splice has ended.
    Active,
}

/// Which cap of a [`Bucket`] was full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Full {
    /// The process-wide count.
    Total,
    /// The client network's count.
    Source,
}

/// One kind of slot: a process-wide count and a count per client network, both bounded (ENGINEERING P1).
struct Bucket {
    /// The process-wide slots.
    total: Arc<Semaphore>,
    /// How many slots one client network may hold.
    per_source: usize,
    /// Slots held per client network. An entry exists only while its count is at least 1, so the map holds at most
    /// as many entries as the bucket has slots.
    sources: Mutex<HashMap<Source, usize>>,
}

impl Bucket {
    /// A bucket of `total` slots, `per_source` of them per network, with map room for `expected` networks.
    fn new(total: usize, per_source: usize, expected: usize) -> Self {
        Self {
            total: Arc::new(Semaphore::new(total)),
            per_source,
            sources: Mutex::new(HashMap::with_capacity(expected)),
        }
    }

    /// Takes one slot for `source`: the process-wide permit and one of the network's share. A refusal holds
    /// nothing (the permit is dropped with it).
    fn take(&self, source: Source) -> Result<OwnedSemaphorePermit, Full> {
        let Ok(permit) = Arc::clone(&self.total).try_acquire_owned() else {
            return Err(Full::Total);
        };
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let held = sources.entry(source).or_insert(0);
        if *held >= self.per_source {
            return Err(Full::Source);
        }
        *held = held.saturating_add(1);
        Ok(permit)
    }

    /// Gives back one of `source`'s slots; the caller drops the permit.
    fn give_back(&self, source: Source) {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = sources.get_mut(&source) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                sources.remove(&source);
            }
        }
    }
}

/// One slot a connection holds, given back when it is dropped: the network's count first, then the permit.
struct Slot {
    /// The router the slot belongs to.
    router: Arc<Router>,
    /// Which bucket it came from.
    pool: Pool,
    /// The client network it is counted against.
    source: Source,
    /// The process-wide permit, released after the network's count.
    _permit: OwnedSemaphorePermit,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.router.bucket(self.pool).give_back(self.source);
    }
}

/// A buffer pair lent from the router's pool for one peek, returned to the pool when the lease is dropped, also
/// when the peek is cancelled.
struct Lease {
    /// The router whose pool the pair goes back to.
    router: Arc<Router>,
    /// The pair; `None` only once it has been returned.
    buffers: Option<Buffers>,
}

impl Lease {
    /// The lent pair.
    fn buffers(&mut self) -> &mut Buffers {
        self.buffers.get_or_insert_with(Buffers::new)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(buffers) = self.buffers.take() {
            self.router
                .pool
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(buffers);
        }
    }
}

/// The edge's TCP side: admits connections, reads their `ClientHello`, picks a route and passes them on.
///
/// Share it as an `Arc<Router>`; [`Router::serve`] runs the accept loop, and [`Router::admit`] with
/// [`Admission::open`] and [`Handoff::splice`] are the same steps for a caller that accepts its own sockets.
pub struct Router {
    /// The routing table.
    routes: Routes,
    /// The bounds.
    limits: Limits,
    /// Slots for connections still peeking.
    peeking: Bucket,
    /// Slots for every connection the edge holds, peeking or spliced.
    active: Bucket,
    /// Buffer pairs not in use. A pair is lent for one peek, so the pool never holds more than
    /// [`Limits::peeking`] pairs; it grows only up to the most connections ever peeking at once.
    pool: Mutex<Vec<Buffers>>,
    /// Counts and logs refusals.
    refusals: RefusalLog,
    /// Counts and logs accept failures.
    accept_failures: AcceptLog,
}

impl Router {
    /// Makes a router for `routes` under `limits`. Limits of 0 are raised to 1.
    #[must_use]
    pub fn new(routes: Routes, limits: Limits) -> Arc<Self> {
        let limits = Limits {
            peeking: limits.peeking.max(1),
            peeking_per_source: limits.peeking_per_source.max(1),
            active: limits.active.max(1),
            active_per_source: limits.active_per_source.max(1),
            ..limits
        };
        Arc::new(Self {
            routes,
            limits,
            peeking: Bucket::new(limits.peeking, limits.peeking_per_source, limits.peeking),
            // Room for as many networks as can peek at once; the map grows past that only while more networks hold
            // spliced connections, never past `active` entries.
            active: Bucket::new(limits.active, limits.active_per_source, limits.peeking),
            pool: Mutex::new(Vec::with_capacity(limits.peeking)),
            refusals: RefusalLog::new(limits.refusal_summary_every),
            accept_failures: AcceptLog::new(ACCEPT_WARN_EVERY),
        })
    }

    /// The routing table.
    #[must_use]
    pub fn routes(&self) -> &Routes {
        &self.routes
    }

    /// Takes a connection slot and a peeking slot for a connection from `peer`, before reading anything from it.
    /// The peeking slot is given back when [`Admission::open`] returns; the connection slot stays with the
    /// [`Handoff`] until its splice has ended.
    ///
    /// # Errors
    ///
    /// [`Refused::Busy`] or [`Refused::SourceBusy`] when the peeking slots, and [`Refused::ActiveBusy`] or
    /// [`Refused::ActiveSourceBusy`] when the connection slots, are all taken or `peer`'s network holds its share.
    /// The refusal is logged and the caller just drops the socket.
    pub fn admit(self: &Arc<Self>, peer: IpAddr) -> Result<Admission, Refused> {
        let source = Source::of(peer);
        let peeking = self.slot(Pool::Peeking, source)?;
        let active = self.slot(Pool::Active, source)?;
        Ok(Admission { peeking, active })
    }

    /// Takes one slot of `pool` for `source`, or logs and returns the refusal.
    fn slot(self: &Arc<Self>, pool: Pool, source: Source) -> Result<Slot, Refused> {
        match self.bucket(pool).take(source) {
            Ok(permit) => Ok(Slot {
                router: Arc::clone(self),
                pool,
                source,
                _permit: permit,
            }),
            Err(full) => {
                let refused = match (pool, full) {
                    (Pool::Peeking, Full::Total) => Refused::Busy,
                    (Pool::Peeking, Full::Source) => Refused::SourceBusy,
                    (Pool::Active, Full::Total) => Refused::ActiveBusy,
                    (Pool::Active, Full::Source) => Refused::ActiveSourceBusy,
                };
                self.refusals.note(refused, None);
                Err(refused)
            }
        }
    }

    /// The bucket a [`Pool`] names.
    fn bucket(&self, pool: Pool) -> &Bucket {
        match pool {
            Pool::Peeking => &self.peeking,
            Pool::Active => &self.active,
        }
    }

    /// Accepts connections on `listener` and passes each admitted connection on in its own task, until the
    /// listener itself breaks.
    ///
    /// Running out of descriptors or memory does not end the loop: it warns (rate-limited), pauses for
    /// [`ACCEPT_BACKOFF`] and accepts again. A connection aborted or reset before it was accepted is skipped at once.
    ///
    /// # Errors
    ///
    /// The accept error that ended the loop, one that says the listener is broken (see [`AcceptFailure`]).
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => match AcceptFailure::of(&error) {
                    AcceptFailure::Retry => continue,
                    AcceptFailure::Pause => {
                        self.accept_failures.note(&error);
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                    AcceptFailure::Fatal => return Err(error),
                },
            };
            let Ok(admission) = self.admit(peer.ip()) else {
                continue;
            };
            tokio::spawn(async move {
                if let Ok(handoff) = admission.open(stream).await {
                    // A reset or an error on either side just ends the connection; there is no one to tell.
                    let _ = handoff.splice().await;
                }
            });
        }
    }

    /// Lends a buffer pair from the pool, or a new one when the pool is empty.
    fn lease(self: &Arc<Self>) -> Lease {
        let buffers = self
            .pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .unwrap_or_else(Buffers::new);
        Lease {
            router: Arc::clone(self),
            buffers: Some(buffers),
        }
    }

    /// How many buffer pairs wait in the pool (tests check that pairs are reused, not reallocated).
    #[cfg(test)]
    pub(crate) fn pooled(&self) -> usize {
        self.pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// A connection's slots while it peeks: a peeking slot, given back when [`Admission::open`] returns, and a
/// connection slot, which the [`Handoff`] keeps. Dropping it gives both back.
pub struct Admission {
    /// The peeking slot.
    peeking: Slot,
    /// The connection slot.
    active: Slot,
}

impl Admission {
    /// Reads `client`'s `ClientHello`, picks its route, connects to the service and replays the bytes read so far.
    ///
    /// The peeking slot and the buffers are given back when this returns, whatever the answer; on success the
    /// connection slot moves into the [`Handoff`].
    ///
    /// # Errors
    ///
    /// The [`Refused`] reason, already logged. The caller drops `client`, which closes it.
    pub async fn open(self, mut client: TcpStream) -> Result<Handoff, Refused> {
        let Self { peeking, active } = self;
        let router = &peeking.router;
        let limits = router.limits;
        // Without this, the client's later small writes could wait for an acknowledgement before being sent on.
        let _ = client.set_nodelay(true);
        // Best effort: a socket that refuses keepalive still has the drain deadline and the connection caps.
        let _ = SockRef::from(&client).set_tcp_keepalive(&KEEPALIVE);
        let mut lease = router.lease();
        let buffers = lease.buffers();
        let Ok(answer) = timeout(
            limits.peek_deadline,
            read_hello(&mut client, buffers, router),
        )
        .await
        else {
            router.refusals.note(Refused::Deadline, None);
            return Err(Refused::Deadline);
        };
        let (filled, route) = answer?;
        let prefix = buffers.input.get(..filled).unwrap_or_default();
        let target = match timeout(
            limits.connect_deadline,
            connect_and_replay(route.to, prefix),
        )
        .await
        {
            Ok(Ok(target)) => target,
            Ok(Err(_)) => {
                router.refusals.note(Refused::ServiceUnreachable, None);
                return Err(Refused::ServiceUnreachable);
            }
            Err(_) => {
                router.refusals.note(Refused::ServiceTimedOut, None);
                return Err(Refused::ServiceTimedOut);
            }
        };
        Ok(Handoff {
            client,
            target,
            route,
            drain: limits.drain_deadline,
            _active: active,
        })
    }
}

/// Reads into `buffers.input` until the parser answers, and picks the route for a parsed hello. Returns how many
/// bytes were read (all of them are replayed) and the route.
///
/// The parser is asked again only once the stream holds as many bytes as its last [`Peek::NeedMore`] named. Asking
/// after every read would let a client that sends one byte at a time make the edge re-read its hello from the
/// start for every byte.
async fn read_hello<R: AsyncRead + Unpin>(
    client: &mut R,
    buffers: &mut Buffers,
    router: &Router,
) -> Result<(usize, Route), Refused> {
    let mut filled = 0_usize;
    let mut needed = 1_usize;
    loop {
        let Some(room) = buffers
            .input
            .get_mut(filled..)
            .filter(|room| !room.is_empty())
        else {
            // The parser never asks for more than `MAX_PEEK` bytes, which is the buffer's size.
            router
                .refusals
                .note(Refused::Malformed(Malformed::TooLarge), None);
            return Err(Refused::Malformed(Malformed::TooLarge));
        };
        let read = match client.read(room).await {
            Ok(0) => {
                router.refusals.note(Refused::Closed, None);
                return Err(Refused::Closed);
            }
            Ok(read) => read,
            Err(_) => {
                router.refusals.note(Refused::ReadFailed, None);
                return Err(Refused::ReadFailed);
            }
        };
        filled = filled.saturating_add(read);
        if filled < needed {
            continue;
        }
        #[cfg(test)]
        {
            buffers.peeks = buffers.peeks.saturating_add(1);
        }
        let input = buffers.input.get(..filled).unwrap_or_default();
        let refused = match client_hello::peek(input, &mut buffers.scratch) {
            Peek::NeedMore(more) => {
                needed = more;
                continue;
            }
            Peek::Parsed(hello) => {
                if let Some(route) = router.routes.pick(&hello) {
                    return Ok((filled, route));
                }
                router.refusals.note(Refused::NoRoute, hello.server_name);
                return Err(Refused::NoRoute);
            }
            Peek::NotTls => Refused::NotTls,
            Peek::Malformed(reason) => Refused::Malformed(reason),
        };
        router.refusals.note(refused, None);
        return Err(refused);
    }
}

/// Connects to the local service and writes the client's first bytes into it before anything else.
async fn connect_and_replay(to: SocketAddr, prefix: &[u8]) -> io::Result<TcpStream> {
    let mut target = TcpStream::connect(to).await?;
    target.set_nodelay(true)?;
    target.write_all(prefix).await?;
    Ok(target)
}

/// A connection the edge passed on: the client's socket and the service's, with the hello already replayed.
pub struct Handoff {
    /// The client's connection.
    client: TcpStream,
    /// The connection to the local service.
    target: TcpStream,
    /// Where it went, and why.
    route: Route,
    /// How long the second direction may go without moving a byte once the first has ended.
    drain: Duration,
    /// The connection slot, given back when the splice ends (or the handoff is dropped).
    _active: Slot,
}

impl Handoff {
    /// Where the connection went, and which rule sent it there.
    #[must_use]
    pub fn route(&self) -> Route {
        self.route
    }

    /// Copies bytes both ways until both directions have ended, and returns how many bytes went up (client to
    /// service) and down.
    ///
    /// When one side ends its stream, the other side's write half is shut down and the opposite direction keeps
    /// flowing, so a client that half-closes after its request still gets its answer. That second direction is cut
    /// once it has moved no byte for [`Limits::drain_deadline`]; then both connections are closed.
    ///
    /// # Errors
    ///
    /// The first read or write error on either side, or [`io::ErrorKind::TimedOut`] when the second direction
    /// stayed silent for the drain deadline. Both connections are closed when the handoff is dropped.
    pub async fn splice(mut self) -> io::Result<(u64, u64)> {
        let drain = self.drain;
        let progress = Progress::new();
        let (client_read, mut client_write) = self.client.split();
        let (target_read, mut target_write) = self.target.split();
        let mut client_read = Watched::new(client_read, &progress);
        let mut target_read = Watched::new(target_read, &progress);
        let mut up = std::pin::pin!(pass_on(&mut client_read, &mut target_write));
        let mut down = std::pin::pin!(pass_on(&mut target_read, &mut client_write));
        tokio::select! {
            sent = &mut up => {
                let sent = sent?;
                Ok((sent, drain_rest(down, drain, &progress).await?))
            }
            received = &mut down => {
                let received = received?;
                Ok((drain_rest(up, drain, &progress).await?, received))
            }
        }
    }
}

/// Copies one direction until its reader ends, then passes the end on by shutting the writer down.
async fn pass_on<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    from: &mut R,
    to: &mut W,
) -> io::Result<u64> {
    let copied = tokio::io::copy(from, to).await?;
    to.shutdown().await?;
    Ok(copied)
}

/// When a splice last read a byte, in either direction. Once one direction has ended, only the other one can move
/// it, so it tells [`drain_rest`] when the remaining direction last made progress.
///
/// It lives on the splice's stack and is shared by reference, so it costs no allocation per connection. The time is
/// kept as nanoseconds since the splice began, in an atomic, so the splice's future stays sendable.
struct Progress {
    /// When the splice began; the stored offsets count from here.
    began: Instant,
    /// Nanoseconds from `began` to the last read that returned bytes; 0 until one does.
    moved: AtomicU64,
}

impl Progress {
    /// Starts counting now.
    fn new() -> Self {
        Self {
            began: Instant::now(),
            moved: AtomicU64::new(0),
        }
    }

    /// Records that bytes moved just now.
    fn mark(&self) {
        let since = Instant::now().saturating_duration_since(self.began);
        let nanos = u64::try_from(since.as_nanos()).unwrap_or(u64::MAX);
        self.moved.store(nanos, AtomicOrdering::Relaxed);
    }

    /// When bytes last moved, or when the splice began if none have.
    fn last(&self) -> Instant {
        let moved = Duration::from_nanos(self.moved.load(AtomicOrdering::Relaxed));
        self.began.checked_add(moved).unwrap_or(self.began)
    }
}

/// A read half that marks its splice's [`Progress`] whenever a read returns bytes. One clock read per read call,
/// which is small next to the read itself.
struct Watched<'a, R> {
    /// The read half being copied from.
    inner: R,
    /// The splice's progress mark.
    progress: &'a Progress,
}

impl<'a, R> Watched<'a, R> {
    /// Watches `inner` for `progress`.
    fn new(inner: R, progress: &'a Progress) -> Self {
        Self { inner, progress }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Watched<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let answer = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(answer, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.progress.mark();
        }
        answer
    }
}

/// Lets the second direction of a splice run while it keeps moving bytes, and cuts it once it has been silent for
/// `drain`. Silence counts from the later of the splice's last byte in either direction (the [`Progress`] mark is
/// shared, and an end of stream marks nothing) and the moment the first direction ended. So the second direction
/// always gets a full `drain` after that end, even when the whole splice had been idle for longer before it.
async fn drain_rest<F: Future<Output = io::Result<u64>> + Unpin>(
    mut rest: F,
    drain: Duration,
    progress: &Progress,
) -> io::Result<u64> {
    let ended = Instant::now();
    loop {
        let deadline = progress.last().max(ended) + drain;
        if let Ok(result) = timeout_at(deadline, &mut rest).await {
            return result;
        }
        // The timer fired; bytes that moved since it was set push the deadline on.
        if progress.last().max(ended) + drain <= Instant::now() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the second direction moved no byte within the drain deadline",
            ));
        }
    }
}

/// Routing, bounds and byte-exact pass-through over real loopback sockets, with the captured hellos.
#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;
