//! What the node does by itself when the host wakes or its network changes (#580): it tries
//! every configured peer again at once, and tells the relay paths to do the same.
//!
//! Without this, a peer learns nothing until a `WireGuard` timer fires. After a long sleep
//! every session is expired, an expired session starts no handshake until this host has data
//! to send, and a peer that waits for us stays silent.
//!
//! Two small clocks decide when a round runs. [`SleepWatch`] notices a sleep. [`Rounds`] runs
//! a round at once for a real change and bounds the rate while routes keep changing, so two
//! hosts that wake together, or a host with churning routes, cannot start a handshake storm.
//! Both take the time as arguments, so tests drive them without sleeping.
//!
//! [`Episodes`] measures what the person sees: how long after the node started, woke or
//! changed networks the first peer answered. `mesh status` and the Mac app show it.

use crate::policy::model::PublicKey;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::time::Instant;

/// How far the wall clock must run ahead of the awake clock to mean the host slept. Smaller
/// steps are ordinary clock corrections.
const SLEEP_GAP: Duration = Duration::from_secs(2);
/// The least time between two rounds.
const SPACING: Duration = Duration::from_millis(250);
/// Rounds that may follow each other [`SPACING`] apart. One wake or network change sends a
/// few notifications over a second or two; all of them fit.
const BURST: u32 = 8;
/// Separate immediate-round allowance for new source addresses (J1487-4), so a genuine
/// source-address change after route churn runs at once without waiting for [`REFILL`],
/// while a flapping source address stays bounded.
const SOURCE_BURST: u32 = 3;
/// One new-source allowance refills per this period.
const SOURCE_REFILL: Duration = Duration::from_secs(10);
/// How far before the moment that caused it a handshake time may lie. The engine reports a
/// handshake's age, so its time comes out a few milliseconds early: an answer that took
/// less than that would look older than the round that asked for it.
const HANDSHAKE_SLACK: Duration = Duration::from_millis(50);
/// Once the burst is spent, one more round is allowed per this period.
const REFILL: Duration = Duration::from_secs(4);
/// Rounds closer together than this belong to one episode: only the first of them sends to
/// every peer, the later ones as [`round_sends`] says.
const EPISODE_QUIET: Duration = Duration::from_secs(10);
/// A peer that answered this recently is left alone by a later round: the notices of one
/// change arrive within a second or two, and its answer stands for all of them.
pub const ANSWERED_RECENTLY: Duration = Duration::from_secs(3);
/// A later round leaves a peer it asked this recently alone, unless the node now sends
/// from another address: the question before may still be on its way. It stays short
/// because the first question after a link returns can be lost on a direct path, and
/// the next notice of the change, some hundred milliseconds later, is what repeats it.
/// Subsequent repeats in the same burst back off exponentially up to [`ASK_AGAIN_MAX`]
/// so peers with round trips above 500 ms keep their in-flight handshake slots (J1487-8).
pub const ASK_AGAIN: Duration = Duration::from_millis(300);
/// Upper bound on per-peer repeat backoff within one episode (J1487-8).
const ASK_AGAIN_MAX: Duration = Duration::from_secs(5);
/// The most peers a later round asks. Rounds follow each other every [`REFILL`] at most
/// once the burst is spent, so a network that never settles costs at most this many
/// handshakes per 4 s (128 a second), however large the mesh.
pub const LATER_ROUND_CAP: usize = 512;

/// How often an open measurement looks for the first handshake while it is young, and later.
const LOOK: Duration = Duration::from_millis(20);
/// See [`LOOK`].
const LATE_LOOK: Duration = Duration::from_millis(250);
/// After this age a measurement looks every [`LATE_LOOK`].
const YOUNG: Duration = Duration::from_secs(2);
/// A measurement with no answer after this long is given up, so an idle node stops looking.
const GIVE_UP: Duration = Duration::from_secs(60);
/// A network change this soon after an answer is a late notice of the change just
/// measured (a path monitor reports it after the routes already work), not a new one.
const SETTLE: Duration = Duration::from_secs(3);
/// How far after a handshake time a change may lie and still count as before it: the
/// time of an immediate answer comes out a few milliseconds early.
const EARLY_STAMP: Duration = Duration::from_millis(10);
/// The most changes an open measurement remembers; the oldest later ones are dropped.
const KEPT_CHANGES: usize = 32;

/// How long one recovery took.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Measured {
    /// When it began (the node started, noticed the wake or heard of the change), in Unix
    /// seconds.
    pub at: u64,
    /// From the beginning to the first handshake with any peer; `None` while none has
    /// answered.
    pub first_peer_ms: Option<u64>,
    /// From the last network change before that handshake, which is when the network became
    /// usable if it was down. `None` while none has answered.
    pub after_change_ms: Option<u64>,
}

/// The latest measurement of each kind since the node started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The start of this node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<Measured>,
    /// The latest wake from sleep.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wake: Option<Measured>,
    /// The latest network change that was no part of a start or a wake.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_change: Option<Measured>,
}

/// What began the measurement under way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cause {
    Start,
    Wake,
    NetworkChange,
}

/// A measurement still waiting for its first handshake.
struct Open {
    cause: Cause,
    /// When it began, on the clock handshake times use.
    began: SystemTime,
    /// When it began, on the monotonic clock: its age and its end follow this one, so
    /// setting the wall clock cannot keep it open.
    opened: Instant,
    /// The network changes since `began`, oldest first, `began` itself leading.
    changes: Vec<SystemTime>,
    /// When to look at the handshake times next.
    look: Instant,
}

/// Measures from a start, wake or network change to the first peer that answers.
#[derive(Default)]
pub struct Episodes {
    report: Report,
    open: Option<Open>,
    /// When the last measurement was answered.
    answered: Option<Instant>,
}

impl Episodes {
    /// What was measured so far.
    #[must_use]
    pub fn report(&self) -> Report {
        self.report
    }

    /// The node starts now.
    pub fn start(&mut self, wall: SystemTime, now: Instant) {
        self.begin(Cause::Start, wall, now);
    }

    /// The network changed, after a sleep if `woke`. A change while a measurement is open
    /// belongs to it, and so does one within [`SETTLE`] of its answer, which leaves the
    /// report as it is; a wake begins a new one.
    pub fn changed(&mut self, woke: bool, wall: SystemTime, now: Instant) {
        let settling = self
            .answered
            .is_some_and(|at| now.saturating_duration_since(at) < SETTLE);
        match self.open.as_mut() {
            _ if woke => self.begin(Cause::Wake, wall, now),
            Some(open) => {
                if open.changes.len() >= KEPT_CHANGES {
                    open.changes.remove(1);
                }
                open.changes.push(wall);
            }
            None if settling => {}
            None => self.begin(Cause::NetworkChange, wall, now),
        }
    }

    /// Wait until the open measurement should look again, or forever while none is open.
    pub async fn due(&self) {
        match &self.open {
            Some(open) => tokio::time::sleep_until(open.look).await,
            None => std::future::pending().await,
        }
    }

    /// Look at every peer's latest handshake time, at `now`.
    pub fn look(&mut self, handshakes: impl Iterator<Item = SystemTime>, now: Instant) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        let age = now.saturating_duration_since(open.opened);
        let asked = open
            .began
            .checked_sub(HANDSHAKE_SLACK)
            .unwrap_or(open.began);
        if let Some(first) = handshakes.filter(|at| *at > asked).min() {
            // A time up to the slack before `from` is an answer in no measurable time.
            let since = |from: SystemTime| match first.duration_since(from) {
                Ok(took) => Some(millis(took)),
                Err(early) => (early.duration() < HANDSHAKE_SLACK).then_some(0),
            };
            // The change before the answer: later ones may be known by now.
            let before = open
                .changes
                .iter()
                .rev()
                .find(|change| {
                    !change
                        .duration_since(first)
                        .is_ok_and(|after| after > EARLY_STAMP)
                })
                .copied()
                .unwrap_or(open.began);
            let measured = Measured {
                at: unix_secs(open.began),
                first_peer_ms: since(open.began),
                after_change_ms: since(before),
            };
            *self.report.slot(open.cause) = Some(measured);
            if open.cause == Cause::Start {
                infraternal_plugin_api::startup::mark(
                    infraternal_plugin_api::startup::Step::FirstPeer,
                );
            }
            self.open = None;
            self.answered = Some(now);
        } else if age >= GIVE_UP {
            self.open = None;
        } else {
            open.look = now + if age < YOUNG { LOOK } else { LATE_LOOK };
        }
    }

    /// Open a measurement, shown as unanswered until [`Self::look`] finds a handshake.
    fn begin(&mut self, cause: Cause, wall: SystemTime, now: Instant) {
        *self.report.slot(cause) = Some(Measured {
            at: unix_secs(wall),
            first_peer_ms: None,
            after_change_ms: None,
        });
        self.open = Some(Open {
            cause,
            began: wall,
            opened: now,
            changes: vec![wall],
            look: now + LOOK,
        });
    }
}

impl Report {
    /// Where the measurement of `cause` is kept.
    fn slot(&mut self, cause: Cause) -> &mut Option<Measured> {
        match cause {
            Cause::Start => &mut self.start,
            Cause::Wake => &mut self.wake,
            Cause::NetworkChange => &mut self.network_change,
        }
    }
}

/// Whole milliseconds, as reports give them.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Seconds since the Unix epoch.
fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Minimum wait before asking a silent peer again within the same episode without
/// a source-address move (J1487-8).
///
/// The first repeat waits [`ASK_AGAIN`] (300 ms) so a lost first question recovers
/// quickly. Subsequent repeats double (600 ms, 1.2 s, 2.4 s, capped at 5 s) so
/// peers with RTT > 500 ms keep their two newest `WireGuard` handshake slots during
/// a burst of notices.
#[must_use]
fn repeat_wait(asks_in_episode: u32) -> Duration {
    match asks_in_episode {
        0 => Duration::ZERO,
        1 => ASK_AGAIN,
        n => {
            let shift = (n - 1).min(4);
            ASK_AGAIN.saturating_mul(1u32 << shift).min(ASK_AGAIN_MAX)
        }
    }
}

/// Whether a round sends to one peer. An episode's first round (`silent_since` is `None`)
/// sends to every peer. A later one sends only to a peer that has answered this node
/// before (`heard`), unless its last handshake (`last`) is both of this episode and
/// younger than [`ANSWERED_RECENTLY`] at `now`: a peer that answered earlier is asked
/// again, since the network changed once more after its answer, and a peer that never
/// answered is not asked again and again.
#[must_use]
pub fn round_sends(
    silent_since: Option<SystemTime>,
    heard: bool,
    last: Option<SystemTime>,
    now: SystemTime,
) -> bool {
    silent_since.is_none_or(|since| {
        // A time just ahead of `now` is an answer that has just arrived.
        let recent = |at: SystemTime| {
            let ago = now.duration_since(at).ok();
            ago.is_none_or(|ago| ago < ANSWERED_RECENTLY)
        };
        heard && !last.is_some_and(|at| at >= since && recent(at))
    })
}

/// What the rounds remember from one to the next: which peers ever answered, and where a
/// capped round stopped.
#[derive(Debug)]
pub struct RoundMemory<K> {
    /// Peers this node has had authenticated traffic or a handshake from.
    heard: BTreeSet<K>,
    /// The last peer the latest capped round asked; the next one starts after it.
    cursor: Option<K>,
    /// For each peer ever asked, the number of the latest round that asked it.
    asked: Arc<BTreeMap<K, u64>>,
    /// For each peer ever asked, when.
    asked_at: BTreeMap<K, SystemTime>,
    /// How many times each peer has been asked in the current episode without an answer
    /// or source-address move, for per-peer repeat backoff (J1487-8).
    episode_asks: BTreeMap<K, u32>,
    /// The address the node sent from at the latest round that knew one.
    source: Option<IpAddr>,
}

impl<K> Default for RoundMemory<K> {
    fn default() -> Self {
        Self {
            heard: BTreeSet::new(),
            cursor: None,
            asked: Arc::default(),
            asked_at: BTreeMap::new(),
            episode_asks: BTreeMap::new(),
            source: None,
        }
    }
}

/// The local address the OS routing table picks for the default route, without sending
/// any packet (`UdpSocket::connect` only queries the routing table). Tries IPv4 first
/// and falls back to IPv6 so IPv6-only hosts also observe source changes (J1552 P3-9).
/// Returns `None` when there is no default route.
#[must_use]
pub fn default_source() -> Option<IpAddr> {
    if let Ok(socket) = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        && socket
            // Documentation address (RFC 5737): only the routing table is queried; no packet leaves.
            .connect(std::net::SocketAddr::from(([192, 0, 2, 1], 9)))
            .is_ok()
        && let Ok(addr) = socket.local_addr()
    {
        return Some(addr.ip());
    }
    let socket = std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    // Documentation address (RFC 3849): only the routing table is queried; no packet leaves.
    socket
        .connect(std::net::SocketAddr::from((
            std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            9,
        )))
        .ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

impl<K: Ord + Copy> RoundMemory<K> {
    /// These peers have answered this node.
    pub fn heard_from(&mut self, peers: impl IntoIterator<Item = K>) {
        self.heard.extend(peers);
    }

    /// Whether `source` differs from the last source address recorded, without updating
    /// the stored address yet (so the round itself still observes the move).
    #[must_use]
    pub fn peek_moved(&self, source: Option<IpAddr>) -> bool {
        let Some(source) = source else {
            return false;
        };
        self.source.is_some_and(|before| before != source)
    }

    /// The node sends from `source` now. Whether that is another address than before,
    /// so a question sent earlier may never be answered.
    pub fn moved_to(&mut self, source: Option<IpAddr>) -> bool {
        let Some(source) = source else {
            return false;
        };
        self.source
            .replace(source)
            .is_some_and(|before| before != source)
    }

    /// Which peers have been asked, and by which round last.
    #[must_use]
    pub fn asked(&self) -> Arc<BTreeMap<K, u64>> {
        Arc::clone(&self.asked)
    }

    /// The peers the round `number` at `now` asks, of `peers` with their last handshake
    /// times: those [`round_sends`] picks; in a later round not those whose previous
    /// question is still within its [`repeat_wait`] window, unless the node `moved`, and
    /// at most [`LATER_ROUND_CAP`] of them, taking turns. A peer with a handshake time
    /// has answered.
    pub fn round(
        &mut self,
        number: u64,
        silent_since: Option<SystemTime>,
        moved: bool,
        now: SystemTime,
        peers: impl IntoIterator<Item = (K, Option<SystemTime>)>,
    ) -> Vec<K> {
        if silent_since.is_none() || moved {
            self.episode_asks.clear();
        }
        let mut asked = Vec::new();
        for (peer, last) in peers {
            if let Some(last_at) = last {
                self.heard.insert(peer);
                // If the peer answered since we last asked it (allowing for handshake
                // timestamp rounding slack), reset its repeat backoff.
                if self.asked_at.get(&peer).is_some_and(|asked_at| {
                    let threshold = asked_at.checked_sub(HANDSHAKE_SLACK).unwrap_or(*asked_at);
                    last_at >= threshold
                }) {
                    self.episode_asks.remove(&peer);
                }
            }
            let count = self.episode_asks.get(&peer).copied().unwrap_or(0);
            let wait = repeat_wait(count);
            let on_its_way = silent_since.is_some()
                && !moved
                && self
                    .asked_at
                    .get(&peer)
                    .is_some_and(|at| now.duration_since(*at).is_ok_and(|ago| ago < wait));
            if !on_its_way && round_sends(silent_since, self.heard.contains(&peer), last, now) {
                asked.push(peer);
            }
        }
        if silent_since.is_some() && asked.len() > LATER_ROUND_CAP {
            asked.sort_unstable();
            let next = self
                .cursor
                .map_or(0, |after| asked.partition_point(|peer| *peer <= after));
            let turn = next % asked.len();
            asked.rotate_left(turn);
            asked.truncate(LATER_ROUND_CAP);
            self.cursor = asked.last().copied();
        }
        if !asked.is_empty() {
            let record = Arc::make_mut(&mut self.asked);
            record.extend(asked.iter().map(|peer| (*peer, number)));
            self.asked_at.extend(asked.iter().map(|peer| (*peer, now)));
            for peer in &asked {
                let entry = self.episode_asks.entry(*peer).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
        asked
    }
}

/// For each peer a round has asked, the number of the latest round that did.
pub type Asked = Arc<BTreeMap<PublicKey, u64>>;

/// One round the worker started, as its watchers see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round {
    /// Rounds started so far, this one included; 0 before the first.
    pub number: u64,
    /// How many wakes from sleep the rounds so far answered. A change since the last look
    /// means the host slept in between.
    pub wakes: u64,
    /// How many milliseconds this round waited from request to start, for diagnostics.
    pub waited_ms: u64,
    /// A handshake after this time proves that the peer answers this round: its start, less
    /// [`HANDSHAKE_SLACK`].
    pub began: SystemTime,
    /// `None` for the first round of an episode, which sends to every peer; later rounds
    /// send only to peers with no handshake since this time, when the episode began.
    pub silent_since: Option<SystemTime>,
    /// Which peers the rounds so far have asked: a peer asked by a round carries that
    /// round's `number`. A watcher judges only peers that were asked, and the numbers
    /// let it miss a round without losing track.
    pub asked: Option<Asked>,
}

impl Round {
    /// No round yet.
    pub const NONE: Self = Self {
        number: 0,
        wakes: 0,
        waited_ms: 0,
        began: SystemTime::UNIX_EPOCH,
        silent_since: None,
        asked: None,
    };
}

/// Notices that the host slept: the wall clock keeps running during sleep, and the standard
/// library's monotonic clock stops (macOS and Linux).
pub struct SleepWatch {
    /// The wall clock at the last look.
    wall: SystemTime,
    /// The awake clock at the last look.
    awake: std::time::Instant,
}

impl SleepWatch {
    /// Start watching from the times given.
    #[must_use]
    pub fn new(wall: SystemTime, awake: std::time::Instant) -> Self {
        Self { wall, awake }
    }

    /// Start watching from now.
    #[must_use]
    pub fn start() -> Self {
        Self::new(SystemTime::now(), std::time::Instant::now())
    }

    /// How long the host slept since the last look, if it did. A wall clock set backwards is
    /// no sleep; one set far forwards looks like one, which costs one extra round.
    pub fn observe(&mut self, wall: SystemTime, awake: std::time::Instant) -> Option<Duration> {
        let wall_passed = wall.duration_since(self.wall).unwrap_or_default();
        let awake_passed = awake.saturating_duration_since(self.awake);
        self.wall = wall;
        self.awake = awake;
        wall_passed
            .checked_sub(awake_passed)
            .filter(|slept| *slept >= SLEEP_GAP)
    }

    /// [`Self::observe`] with the current times.
    pub fn check(&mut self) -> Option<Duration> {
        self.observe(SystemTime::now(), std::time::Instant::now())
    }
}

/// When recovery rounds run: at once while the burst lasts, then one per [`REFILL`]. A request
/// is never lost: one that cannot run yet is scheduled.
///
/// A new source address has its own bounded allowance ([`SOURCE_BURST`] refilling at
/// [`SOURCE_REFILL`], J1487-4) so it runs a round at once even after prior route churn
/// spent the normal burst.
pub struct Rounds {
    /// Rounds that may still run [`SPACING`] apart.
    left: u32,
    /// When `left` last grew, or was full.
    refilled: Instant,
    /// Immediate-round tokens reserved for new source addresses (J1487-4).
    source_left: u32,
    /// When `source_left` last grew, or was full.
    source_refilled: Instant,
    /// Whether the currently scheduled round was triggered by a new source address.
    source_triggered: bool,
    /// When the previous round started.
    last: Option<Instant>,
    /// When the scheduled round is due.
    due: Option<Instant>,
    /// When the scheduled round was first requested, for `waited_ms` logging.
    requested_at: Option<Instant>,
    /// Rounds started so far.
    started: u64,
    /// Wakes requested so far.
    wakes: u64,
    /// When the current episode's first round began; `None` before the first round and
    /// after a wake.
    episode: Option<SystemTime>,
}

impl Rounds {
    /// No round yet, and full burst allowances.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            left: BURST,
            refilled: now,
            source_left: SOURCE_BURST,
            source_refilled: now,
            source_triggered: false,
            last: None,
            due: None,
            requested_at: None,
            started: 0,
            wakes: 0,
            episode: None,
        }
    }

    /// Ask for a round. After a sleep the burst is full again, so the round is not held back by
    /// churn from before it.
    pub fn request(&mut self, now: Instant, woke: bool) {
        if woke {
            self.episode = None;
            self.wakes += 1;
            self.left = BURST;
            self.refilled = now;
            self.source_left = SOURCE_BURST;
            self.source_refilled = now;
            self.source_triggered = false;
            self.due = None;
            self.requested_at = None;
        }
        if self.due.is_some() {
            return;
        }
        self.refill(now);
        let mut at = self.last.map_or(now, |last| (last + SPACING).max(now));
        if self.left == 0 {
            at = at.max(self.refilled + REFILL);
        }
        self.due = Some(at);
        self.requested_at = Some(now);
    }

    /// Ask for a round because the host now sends from a new source address (J1487-4).
    ///
    /// While the new-source allowance has tokens, this schedules a round at `now`
    /// immediately (pulling forward any pending delayed round). Once the allowance is
    /// spent, it falls back to the normal [`Self::request`] rate bound.
    pub fn request_new_source(&mut self, now: Instant) {
        self.refill_source(now);
        if self.source_left > 0 {
            self.due = Some(now);
            self.requested_at.get_or_insert(now);
            self.source_triggered = true;
        } else {
            self.request(now, false);
        }
    }

    /// Wait until the scheduled round is due, or forever while none is.
    pub async fn due(&self) {
        match self.due {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    /// The scheduled round starts now, `wall` on the wall clock.
    pub fn begin(&mut self, now: Instant, wall: SystemTime) -> Round {
        self.refill(now);
        self.refill_source(now);
        if std::mem::take(&mut self.source_triggered) {
            self.source_left = self.source_left.saturating_sub(1);
        } else {
            self.left = self.left.saturating_sub(1);
        }
        let waited_ms = self
            .requested_at
            .take()
            .map_or(0, |at| millis(now.saturating_duration_since(at)));
        self.due = None;
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= EPISODE_QUIET)
        {
            self.episode = None;
        }
        self.last = Some(now);
        self.started += 1;
        let began = wall.checked_sub(HANDSHAKE_SLACK).unwrap_or(wall);
        let silent_since = self.episode;
        self.episode.get_or_insert(began);
        Round {
            number: self.started,
            wakes: self.wakes,
            waited_ms,
            began,
            silent_since,
            asked: None,
        }
    }

    /// Add the rounds earned since `refilled`.
    fn refill(&mut self, now: Instant) {
        while self.left < BURST && now.saturating_duration_since(self.refilled) >= REFILL {
            self.left += 1;
            self.refilled += REFILL;
        }
        if self.left == BURST {
            self.refilled = now;
        }
    }

    /// Add the new-source rounds earned since `source_refilled`.
    fn refill_source(&mut self, now: Instant) {
        while self.source_left < SOURCE_BURST
            && now.saturating_duration_since(self.source_refilled) >= SOURCE_REFILL
        {
            self.source_left += 1;
            self.source_refilled += SOURCE_REFILL;
        }
        if self.source_left == SOURCE_BURST {
            self.source_refilled = now;
        }
    }
}

#[cfg(test)]
mod tests {
    //! The sleep watch, the pacing of rounds and the measurements, on injected clocks.
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A two-hour sleep shows as the wall clock running ahead; ordinary time and a clock set
    /// backwards do not.
    #[test]
    fn a_sleep_is_the_wall_clock_running_ahead() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let awake = std::time::Instant::now();
        let mut watch = SleepWatch::new(wall, awake);
        let secs = Duration::from_secs;

        assert_eq!(watch.observe(wall + secs(10), awake + secs(10)), None);
        assert_eq!(
            watch.observe(wall + secs(7_211), awake + secs(11)),
            Some(secs(7_200))
        );
        // The same sleep is reported once.
        assert_eq!(watch.observe(wall + secs(7_212), awake + secs(12)), None);
        assert_eq!(watch.observe(wall + secs(7_000), awake + secs(13)), None);
    }

    /// Run `rounds` over `length` while a change arrives every [`SPACING`], and count rounds.
    fn churn(rounds: &mut Rounds, from: Instant, length: Duration) -> u32 {
        let mut count = 0;
        let mut now = from;
        while now < from + length {
            rounds.request(now, false);
            if rounds.due.is_some_and(|due| due <= now) {
                rounds.begin(now, SystemTime::now());
                count += 1;
            }
            now += SPACING;
        }
        count
    }

    /// A first change runs at once, churn is bounded to a burst plus one round per refill, and
    /// a wake after churn runs at once again.
    #[tokio::test(start_paused = true)]
    async fn changes_run_at_once_and_churn_is_bounded() {
        let start = Instant::now();
        let mut rounds = Rounds::new(start);
        rounds.request(start, false);
        assert_eq!(rounds.due, Some(start));
        assert_eq!(rounds.begin(start, SystemTime::now()).number, 1);

        let minute = Duration::from_secs(60);
        let count = churn(&mut rounds, start + SPACING, minute);
        assert!(
            (BURST - 1 + 14..=BURST + 16).contains(&count),
            "a minute of churn ran {count} rounds"
        );

        let woke = start + SPACING + minute;
        rounds.request(woke, true);
        assert!(rounds.due.is_some_and(|due| due <= woke + SPACING));
        assert_eq!(rounds.begin(woke + SPACING, SystemTime::now()).wakes, 1);
    }

    /// J1487-4: a new source address runs a round at once even after churn spent the normal
    /// burst, and has its own bound so rapid source changes cannot cause a storm.
    #[tokio::test(start_paused = true)]
    async fn new_source_runs_at_once_with_its_own_bound() {
        let start = Instant::now();
        let mut rounds = Rounds::new(start);
        // Spend the normal burst.
        let mut now = start;
        for _ in 0..BURST {
            rounds.request(now, false);
            rounds.begin(now, SystemTime::now());
            now += SPACING;
        }
        // Normal change is now delayed until REFILL.
        rounds.request(now, false);
        assert!(rounds.due.unwrap() > now + Duration::from_secs(1));

        // A new source address pulls the scheduled round forward to `now` at once
        // up to the concrete 3-round new-source burst allowance (J1552 P1-2).
        for i in 0..3u32 {
            let t = now + Duration::from_millis(u64::from(i) * 50);
            rounds.request_new_source(t);
            assert_eq!(rounds.due, Some(t), "source change {i} must run at once");
            let round = rounds.begin(t, SystemTime::now());
            assert_eq!(round.waited_ms, 0);
        }

        // Once the new-source allowance is spent, further rapid source changes are bounded.
        let after = now + Duration::from_millis(200);
        rounds.request_new_source(after);
        assert!(
            rounds.due.unwrap() > after + Duration::from_secs(1),
            "source storm must be rate-bounded"
        );
    }

    /// J1487-6 (portable Linux gate test): a silent peer asked once is skipped at 250 ms
    /// and asked again at 300 ms. Fails if `ASK_AGAIN` regresses to 1 s.
    #[test]
    fn silent_peer_is_reasked_at_300ms_not_1s() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let silent = || [(1_u32, Some(since - Duration::from_secs(60)))];
        let mut memory = RoundMemory::default();
        assert_eq!(memory.round(1, None, false, since, silent()), [1]);
        assert_eq!(
            memory.round(
                2,
                Some(since),
                false,
                since + Duration::from_millis(250),
                silent()
            ),
            Vec::<u32>::new()
        );
        assert_eq!(
            memory.round(
                3,
                Some(since),
                false,
                since + Duration::from_millis(300),
                silent()
            ),
            [1]
        );
    }

    /// J1487-8: during a burst of notices every 250 ms, a peer with a 700 ms round trip is
    /// asked at most twice before its first answer arrives, so neither of its two `WireGuard`
    /// handshake slots is evicted.
    #[test]
    fn slow_rtt_peer_keeps_in_flight_handshake_during_burst() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let silent = || [(1_u32, Some(since - Duration::from_secs(60)))];
        let mut memory = RoundMemory::default();
        let mut asked_at_ms = Vec::new();
        for step in 0..=4u64 {
            let ms = step * 250;
            let now = since + Duration::from_millis(ms);
            let silent_since = (step > 0).then_some(since);
            if !memory
                .round(step + 1, silent_since, false, now, silent())
                .is_empty()
            {
                asked_at_ms.push(ms);
            }
        }
        // Asked at 0 ms and repeated at 500 ms; NOT asked again at 750 ms or 1000 ms
        // (second repeat waits 600 ms -> due at 1100 ms), so a 700 ms RTT answer succeeds.
        assert_eq!(asked_at_ms, vec![0, 500]);
    }

    /// A wake is measured to the first handshake after it, from the wake and from the last
    /// change before the answer; later changes belong to the same wake.
    #[tokio::test(start_paused = true)]
    async fn a_wake_is_measured_to_the_first_answering_peer() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let now = Instant::now();
        let at = |ms| wall + Duration::from_millis(ms);
        let mut episodes = Episodes::default();
        episodes.changed(true, wall, now);
        // The network comes up 300 ms later.
        episodes.changed(false, at(300), now);
        // A handshake from before the sleep proves nothing.
        episodes.look([wall - Duration::from_secs(60)].into_iter(), now);
        assert_eq!(episodes.report().wake.unwrap().first_peer_ms, None);

        episodes.look([at(480), at(450)].into_iter(), now);

        assert_eq!(
            episodes.report(),
            Report {
                wake: Some(Measured {
                    at: 1_000_000,
                    first_peer_ms: Some(450),
                    after_change_ms: Some(150),
                }),
                ..Report::default()
            }
        );
        assert!(episodes.open.is_none());
    }

    /// A change reported after the answer, before the next look or soon after it, leaves
    /// the measurement as the answer made it; a later change is measured anew.
    #[tokio::test(start_paused = true)]
    async fn late_notices_of_a_change_do_not_blank_its_measurement() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let now = Instant::now();
        let at = |ms| wall + Duration::from_millis(ms);
        let later = |ms| now + Duration::from_millis(ms);
        let mut episodes = Episodes::default();
        // The link goes down, comes up ten seconds on, and a peer answers; the path
        // monitor speaks again before the next look.
        episodes.changed(false, wall, now);
        episodes.changed(false, at(10_100), later(10_100));
        episodes.changed(false, at(10_540), later(10_540));
        episodes.look([at(10_480)].into_iter(), later(10_600));
        let measured = Some(Measured {
            at: 1_000_000,
            first_peer_ms: Some(10_480),
            after_change_ms: Some(380),
        });
        assert_eq!(episodes.report().network_change, measured);

        // And again after it.
        episodes.changed(false, at(10_900), later(10_900));
        assert_eq!(episodes.report().network_change, measured);
        assert!(episodes.open.is_none());

        let next = 10_600 + u64::try_from(SETTLE.as_millis()).unwrap();
        episodes.changed(false, at(next), later(next));
        assert_eq!(
            episodes.report().network_change.unwrap().first_peer_ms,
            None
        );
    }

    /// A handshake stamped a few milliseconds before the moment that caused it is an
    /// immediate answer; one from clearly before it is not.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_stamped_just_early_still_answers() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let now = Instant::now();
        let mut episodes = Episodes::default();
        episodes.start(wall, now);
        episodes.look([wall - HANDSHAKE_SLACK].into_iter(), now);
        assert_eq!(episodes.report().start.unwrap().first_peer_ms, None);
        episodes.look([wall - Duration::from_millis(2)].into_iter(), now);
        assert_eq!(episodes.report().start.unwrap().first_peer_ms, Some(0));
    }

    /// Later rounds ask peers heard before that are silent since the episode began, or
    /// whose answer is no longer recent.
    #[test]
    fn later_rounds_ask_silent_and_earlier_answered_peers() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let second = Duration::from_secs(1);
        let (before, after) = (since - second, since + second);
        let soon = after + ANSWERED_RECENTLY - second;
        let later = after + ANSWERED_RECENTLY;
        assert!(round_sends(None, false, None, soon));
        assert!(round_sends(Some(since), true, None, soon));
        assert!(round_sends(Some(since), true, Some(before), soon));
        assert!(!round_sends(Some(since), true, Some(after), soon));
        // An answer stamped just after the round's own time has just arrived.
        assert!(!round_sends(Some(since), true, Some(later + second), later));
        // Five seconds on, another change: the same answer no longer counts.
        assert!(round_sends(Some(since), true, Some(after), later));
        assert!(!round_sends(Some(since), false, None, later));
    }

    /// J1481: a silent peer that answered once is asked again at most once per
    /// [`ASK_AGAIN`], however many notices of one change come, and at once from a new
    /// address.
    #[test]
    fn a_silent_peer_is_not_asked_again_while_the_question_is_on_its_way() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let silent = || [(1_u32, Some(since - Duration::from_secs(60)))];
        let mut memory = RoundMemory::default();
        assert_eq!(memory.round(1, None, false, since, silent()), [1]);
        let soon = since + SPACING;
        let again = memory.round(2, Some(since), false, soon, silent());
        assert_eq!(again, Vec::<u32>::new());
        let home = Some(IpAddr::from([192, 168, 1, 20]));
        assert!(!memory.moved_to(home), "the first address is no move");
        assert!(!memory.moved_to(home));
        let moved = memory.moved_to(Some(IpAddr::from([10, 0, 0, 7])));
        assert_eq!(memory.round(3, Some(since), moved, soon, silent()), [1]);
        let later = soon + ASK_AGAIN;
        assert_eq!(memory.round(4, Some(since), false, later, silent()), [1]);
        // A first round asks everyone, whenever it comes.
        assert_eq!(memory.round(5, None, false, later, silent()), [1]);
    }

    /// A first round asks everyone; a later one remembers who ever answered, asks at most
    /// the cap, and takes turns until all of them have been asked.
    #[test]
    fn later_rounds_are_capped_and_take_turns() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let answered = since + Duration::from_secs(1);
        let mut now = answered + ANSWERED_RECENTLY;
        let count = u32::try_from(LATER_ROUND_CAP).unwrap() * 2 + 76;
        let all = || (0..count).map(|peer| (peer, Some(answered)));
        let mut memory = RoundMemory::default();
        assert_eq!(memory.round(1, None, false, now, all()).len(), 1_100);
        let mut asked = BTreeSet::new();
        for _ in 0..3 {
            // Each later round comes after the one before it is too old to wait for.
            now += ASK_AGAIN;
            let round = memory.round(2, Some(since), false, now, all());
            assert_eq!(round.len(), LATER_ROUND_CAP);
            asked.extend(round);
        }
        assert_eq!(asked.len(), 1_100);
        // A peer whose handshake time is gone is still one that answered; a stranger is not.
        // Wait past the per-peer repeat backoff window (J1487-8) before asking peer 0 again.
        let gone = [(0, None), (count, None)];
        assert_eq!(
            memory.round(3, Some(since), false, now + ASK_AGAIN_MAX, gone),
            vec![0]
        );
    }

    /// A change during the spacing after a round is not lost: it runs when the spacing ends.
    #[tokio::test(start_paused = true)]
    async fn a_change_right_after_a_round_is_run_later() {
        let start = Instant::now();
        let mut rounds = Rounds::new(start);
        rounds.request(start, false);
        rounds.begin(start, SystemTime::now());
        rounds.request(start + Duration::from_millis(40), false);
        assert_eq!(rounds.due, Some(start + SPACING));
    }
}
