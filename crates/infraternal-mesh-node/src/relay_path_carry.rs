//! Starts the relayed pairs' handshakes once a relay carries again or forms a link
//! shortly after a network change (#704, J1487-3, J1487-7, J1551).
//!
//! A recovery round's handshake leaves as soon as the node hears of the change, which
//! can be before a relay connection that outlived the outage carries anything again; it
//! is then lost, and a relay datagram is not sent again. The first datagram or
//! acknowledgement that arrives on a connection after a change shows that it carries
//! now, and the pairs on it get a fresh handshake at that moment, whatever the timing
//! of the change's notices.
//!
//! Both surviving connections that carry again and newly formed links within [`WATCH`]
//! of a network change share one per-relay-slot [`Budget`] (a token bucket of [`PAIRS`]
//! rehandshakes per [`EVERY`], with a round-robin cursor), so peers that settle within
//! the same second fire together while a flapping network with thousands of peers cannot
//! trigger an unbounded rehandshake storm (J1551 P1).
//!
//! What wakes the watch: a change, a queued link, the first arrival on a TCP carrier, the end
//! of a connection, and one deadline for the next token or the end of the window. Only a QUIC
//! carrier that owes its first arrival is polled, every [`QUIC_POLL`]: its transport counts
//! acknowledgement-only packets but reports none of them. Outside the window nothing runs.

use super::{HostId, Live, Peer, Session, Shared, live, lock, read};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

/// How often a QUIC connection that owes its first arrival after a change is looked at. Quinn
/// has no signal for an acknowledgement-only packet, and that can be all a relay sends first.
/// The cost is at most 50 wakes a second, until the first packet or the end of [`WATCH`].
const QUIC_POLL: Duration = Duration::from_millis(20);
/// How long after a change an arrival or a newly formed link still starts fresh
/// handshakes (J1487-3).
pub(super) const WATCH: Duration = Duration::from_secs(30);
/// The least time between two starts on one connection, so a network that keeps
/// changing cannot keep its pairs in handshakes.
const EVERY: Duration = Duration::from_secs(1);
/// The most pairs one start asks, taking turns: with [`EVERY`], at most this many
/// handshakes a second per connection.
pub(super) const PAIRS: usize = 128;

/// Per-relay-slot fresh-rehandshake token bucket (up to [`PAIRS`] per [`EVERY`]),
/// surviving-connection carry cooldown, round-robin cursor, and pending link queue
/// shared between [`watch`] and `publish()`.
struct SlotBudget {
    /// Start of the active [`EVERY`] token-bucket window, if any tokens have been spent.
    window_start: Option<Instant>,
    /// Remaining fresh-rehandshake tokens in the active [`EVERY`] window (at most [`PAIRS`]).
    tokens: usize,
    /// When this relay slot last fired a surviving-connection carry-again start, keeping
    /// repeated arrivals on the same connection at least [`EVERY`] apart (J1487-7).
    last_carry: Option<Instant>,
    /// Last peer asked on this relay slot, for round-robin rotation.
    cursor: Option<HostId>,
    /// Peers whose relay link formed on this slot within [`WATCH`] of a network change
    /// and are waiting for a fresh handshake turn.
    pending_links: HashSet<HostId>,
}

impl Default for SlotBudget {
    fn default() -> Self {
        Self {
            window_start: None,
            tokens: PAIRS,
            last_carry: None,
            cursor: None,
            pending_links: HashSet::new(),
        }
    }
}

impl SlotBudget {
    /// Refill the token bucket to [`PAIRS`] once [`EVERY`] has elapsed since
    /// `window_start`, returning the number of tokens available now.
    fn refill(&mut self, now: Instant) -> usize {
        if self
            .window_start
            .is_some_and(|start| now.duration_since(start) >= EVERY)
        {
            self.window_start = None;
            self.tokens = PAIRS;
        }
        self.tokens
    }

    /// When a surviving connection may start again: a token is left and its last start is at
    /// least [`EVERY`] old. Call after [`Self::refill`].
    fn carry_at(&self, now: Instant) -> Instant {
        let cooled = self.last_carry.map_or(now, |last| last + EVERY);
        cooled.max(self.token_at(now))
    }

    /// When the next token is there. Call after [`Self::refill`].
    fn token_at(&self, now: Instant) -> Instant {
        match self.window_start {
            Some(start) if self.tokens == 0 => start + EVERY,
            _ => now,
        }
    }

    /// Consume `used` tokens from the active window, starting the [`EVERY`] window on
    /// the first token spent.
    fn spend(&mut self, now: Instant, used: usize) {
        if used == 0 {
            return;
        }
        if self.window_start.is_none() {
            self.window_start = Some(now);
        }
        self.tokens = self.tokens.saturating_sub(used);
    }
}

/// Shared per-relay-slot budget for all fresh post-change rehandshakes.
pub(super) struct Budget {
    slots: Mutex<Vec<SlotBudget>>,
    notify: Notify,
    /// How often [`watch`] woke, for the idle-cost tests.
    #[cfg(test)]
    pub(super) carry_timer_ticks: std::sync::atomic::AtomicU64,
    /// How often the size watchers of these paths woke, for the idle-cost tests.
    #[cfg(test)]
    pub(super) mtu_timer_ticks: std::sync::atomic::AtomicU64,
}

impl Budget {
    /// Create a budget covering `relays` relay slots.
    pub(super) fn new(relays: usize) -> Self {
        Self {
            slots: Mutex::new((0..relays).map(|_| SlotBudget::default()).collect()),
            notify: Notify::new(),
            #[cfg(test)]
            carry_timer_ticks: 0.into(),
            #[cfg(test)]
            mtu_timer_ticks: 0.into(),
        }
    }

    /// When the queued link handshakes can go on: the earliest token of a slot that has some.
    fn next_link_turn(&self, now: Instant) -> Option<Instant> {
        lock(&self.slots)
            .iter_mut()
            .filter(|slot| !slot.pending_links.is_empty())
            .map(|slot| {
                slot.refill(now);
                slot.token_at(now)
            })
            .min()
    }
}

/// A connection waiting for its first arrival after a change.
struct Watched {
    live: Arc<Live>,
    /// What had arrived on it when last looked at before any rate-limited arrival.
    seen: u64,
    /// When the latest change was heard of.
    noticed: Instant,
    /// When to stop waiting.
    until: Instant,
}

impl Watched {
    /// Wait for the first arrival on `live` from now until [`WATCH`] after `noticed`.
    fn start(live: Arc<Live>, noticed: Instant) -> Self {
        live.awaited.store(true, Ordering::SeqCst);
        Self {
            seen: arrivals(&live),
            live,
            noticed,
            until: noticed + WATCH,
        }
    }
}

impl Drop for Watched {
    /// Stop arrivals from waking the watch.
    fn drop(&mut self) {
        self.live.awaited.store(false, Ordering::SeqCst);
    }
}

/// Whether `shared` heard of a network change within [`WATCH`].
///
/// Used when a link forms on a replaced or newly connected relay so pairs whose
/// sessions are still live also get a fresh handshake (J1487-3, W1).
pub(super) fn recently_changed(shared: &Shared) -> bool {
    shared
        .network
        .borrow()
        .at
        .is_some_and(|at| at.elapsed() < WATCH)
}

/// Queue `host` on relay slot `index` for a fresh rehandshake under that slot's
/// [`Budget`] (1/s, [`PAIRS`] per turn, round-robin cursor) (J1487-3, J1551 P1).
pub(super) fn request_link_rehandshake(shared: &Shared, index: usize, host: HostId) {
    {
        let mut slots = lock(&shared.carry.slots);
        if let Some(slot) = slots.get_mut(index) {
            slot.pending_links.insert(host);
        } else {
            return;
        }
    }
    shared.carry.notify.notify_one();
}

/// Drop the queued handshakes of a removed pair, so a replacement does not inherit them.
pub(super) fn forget(shared: &Shared, host: HostId) {
    for slot in lock(&shared.carry.slots).iter_mut() {
        slot.pending_links.remove(&host);
    }
}

/// What has arrived on `live` so far: every datagram of a QUIC connection,
/// acknowledgements included; the relayed datagrams and notices of a TCP one.
fn arrivals(live: &Live) -> u64 {
    match &live.client {
        Session::Quic(client) => client.connection().stats().udp_rx.datagrams,
        Session::Tcp(_) => live.arrived.load(Ordering::SeqCst),
    }
}

/// Count an arrival on `live` and wake [`watch`] if it waits for one. QUIC counts its own
/// packets. Sequentially consistent with [`Watched::start`]: either the watch counts this
/// arrival, or this sees that it is awaited.
pub(super) fn note_arrival(shared: &Shared, live: &Live) {
    if matches!(live.client, Session::Tcp(_)) {
        live.arrived.fetch_add(1, Ordering::SeqCst);
        if live.awaited.load(Ordering::SeqCst) {
            shared.carry.notify.notify_one();
        }
    }
}

/// Let [`watch`] drop a connection that ended.
pub(super) fn connection_ended(shared: &Shared) {
    shared.carry.notify.notify_one();
}

/// Watch every relay connection after each network change, and drain newly formed
/// post-change link handshakes through the same per-slot [`Budget`].
pub(super) async fn watch(shared: Arc<Shared>) {
    let mut changes = shared.network.subscribe();
    let mut watched: Vec<Watched> = Vec::new();
    let mut wake_at: Option<Instant> = None;
    loop {
        tokio::select! {
            news = changes.changed() => {
                if news.is_err() {
                    return;
                }
                let noticed = Instant::now();
                for index in 0..shared.relays.len() {
                    let Some(live) = live(&shared, index) else {
                        continue;
                    };
                    let known = watched.iter_mut().find(|known| Arc::ptr_eq(&known.live, &live));
                    if let Some(known) = known {
                        (known.noticed, known.until) = (noticed, noticed + WATCH);
                    } else {
                        watched.push(Watched::start(live, noticed));
                    }
                }
            }
            () = shared.carry.notify.notified() => {}
            // sleep: the one deadline computed below; none while nothing is pending.
            () = tokio::time::sleep_until(wake_at.unwrap_or_else(Instant::now).into()),
                if wake_at.is_some() => {}
        }
        #[cfg(test)]
        shared
            .carry
            .carry_timer_ticks
            .fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        let mut sooner = |at: Instant| next = Some(next.map_or(at, |next| next.min(at)));
        watched.retain_mut(|known| {
            let turn = known.turn(&shared, now);
            if let Some(at) = turn {
                sooner(at);
            }
            turn.is_some()
        });
        flush_pending_links(&shared, now);
        if let Some(at) = shared.carry.next_link_turn(now) {
            // A queue that a flush leaves behind with tokens in hand only waits for its window.
            let end = shared.network.borrow().at.map_or(now, |at| at + WATCH);
            sooner(if at > now {
                at.min(end)
            } else {
                end.max(now + QUIC_POLL)
            });
        }
        wake_at = next;
    }
}

impl Watched {
    /// Start the fresh handshakes of this connection if it carried again and its slot has
    /// budget. Returns when to look again, or `None` once it needs no more watching.
    fn turn(&mut self, shared: &Shared, now: Instant) -> Option<Instant> {
        let index = self.live.index;
        let current = live(shared, index).is_some_and(|live| Arc::ptr_eq(&live, &self.live));
        // A connection that was replaced links its pairs again in `publish`,
        // which queues them in `Budget::pending_links`.
        if now >= self.until || !current {
            return None;
        }
        let seen = arrivals(&self.live);
        if seen == self.seen {
            return Some(match &self.live.client {
                Session::Quic(_) => self.until.min(now + QUIC_POLL),
                // `note_arrival` wakes the watch before this.
                Session::Tcp(_) => self.until,
            });
        }
        let (limit, cursor) = {
            let mut slots = lock(&shared.carry.slots);
            let slot = slots.get_mut(index)?;
            let available = slot.refill(now);
            let at = slot.carry_at(now);
            if at > now {
                // Keep `seen` unchanged while rate-limited so this arrival still fires once
                // `EVERY` has elapsed (J1487-7), and let no further arrival wake the watch.
                self.live.awaited.store(false, Ordering::SeqCst);
                return Some(self.until.min(at));
            }
            slot.last_carry = Some(now);
            (available, slot.cursor)
        };
        let (asked, next_cursor, _) = select_and_fire(shared, &self.live, cursor, None, limit);
        {
            let mut slots = lock(&shared.carry.slots);
            if let Some(slot) = slots.get_mut(index) {
                slot.spend(now, asked);
                slot.cursor = next_cursor;
            }
        }
        report(index, now.duration_since(self.noticed), asked);
        None
    }
}

/// Drain up to the slot's remaining token-bucket allowance (at most [`PAIRS`] per
/// [`EVERY`]) of queued post-change link rehandshakes, sharing the same cursor and token
/// bucket as [`watch`].
fn flush_pending_links(shared: &Shared, now: Instant) {
    let noticed = shared.network.borrow().at;
    let active_window = noticed.is_some_and(|at| now.saturating_duration_since(at) < WATCH);
    if !active_window {
        let mut slots = lock(&shared.carry.slots);
        for slot in slots.iter_mut() {
            slot.pending_links.clear();
        }
        return;
    }
    let after = noticed.map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
    for index in 0..shared.relays.len() {
        let turn = {
            let mut slots = lock(&shared.carry.slots);
            let Some(slot) = slots.get_mut(index) else {
                continue;
            };
            if slot.pending_links.is_empty() {
                continue;
            }
            let Some(live) = live(shared, index) else {
                slot.pending_links.clear();
                continue;
            };
            let available = slot.refill(now);
            if available == 0 {
                continue;
            }
            let filter: HashSet<HostId> = slot.pending_links.iter().copied().collect();
            let cursor = slot.cursor;
            Some((live, filter, cursor, available))
        };
        let Some((live, filter, cursor, limit)) = turn else {
            continue;
        };
        let (asked, next_cursor, fired) =
            select_and_fire(shared, &live, cursor, Some(&filter), limit);
        let active_hosts: HashSet<HostId> = read(&shared.peers)
            .values()
            .filter(|peer| {
                read(&peer.active)
                    .as_ref()
                    .is_some_and(|(on, _)| Arc::ptr_eq(on, &live))
            })
            .map(|peer| peer.host)
            .collect();
        {
            let mut slots = lock(&shared.carry.slots);
            if let Some(slot) = slots.get_mut(index) {
                slot.spend(now, asked);
                slot.cursor = next_cursor;
                for host in &fired {
                    slot.pending_links.remove(host);
                }
                slot.pending_links
                    .retain(|host| active_hosts.contains(host));
            }
        }
        if asked > 0 {
            report(index, after, asked);
        }
    }
}

/// Say on standard error, which is the Mac node's log, that relay `index` carried again
/// `after` the latest change and that `asked` pairs got a handshake. The time is in Unix
/// milliseconds, to set beside the power events' times; at most [`PAIRS`] pairs per
/// connection per [`EVERY`].
fn report(index: usize, after: Duration, asked: usize) {
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    eprintln!(
        "Infraternal Mesh relay {index} carries again at {} ({} ms after a change); asked {asked}",
        at.as_millis(),
        after.as_millis()
    );
}

/// Send a fresh handshake to the pairs whose packets go over `live` and whose sessions
/// this end starts, at most [`PAIRS`] of them, starting after `cursor`; return how many
/// and the updated cursor.
#[cfg(test)]
pub(super) fn start(
    shared: &Shared,
    live: &Arc<Live>,
    cursor: Option<HostId>,
    only: Option<&HashSet<HostId>>,
) -> (usize, Option<HostId>) {
    let (asked, next_cursor, _) = select_and_fire(shared, live, cursor, only, PAIRS);
    (asked, next_cursor)
}

/// Select up to `limit.min(PAIRS)` eligible peers on `live` (optionally restricted to
/// `only`), rotate past `cursor`, spawn their `rehandshake` callbacks, and return
/// `(count, next_cursor, asked_hosts)`.
fn select_and_fire(
    shared: &Shared,
    live: &Arc<Live>,
    mut cursor: Option<HostId>,
    only: Option<&HashSet<HostId>>,
    limit: usize,
) -> (usize, Option<HostId>, Vec<HostId>) {
    let mut pairs: Vec<Arc<Peer>> = read(&shared.peers)
        .values()
        .filter(|peer| {
            if let Some(only) = only
                && !only.contains(&peer.host)
            {
                return false;
            }
            let carried = read(&peer.active)
                .as_ref()
                .is_some_and(|(on, _)| Arc::ptr_eq(on, live));
            carried && (peer.both_start || shared.local < peer.key)
        })
        .cloned()
        .collect();
    let cap = limit.min(PAIRS);
    if pairs.len() > cap {
        pairs.sort_unstable_by_key(|peer| peer.host.0);
        let next = cursor.map_or(0, |after| {
            pairs.partition_point(|peer| peer.host.0 <= after.0)
        });
        let turn = next % pairs.len();
        pairs.rotate_left(turn);
        pairs.truncate(cap);
        cursor = pairs.last().map(|peer| peer.host);
    }
    let asked = pairs.len();
    let hosts: Vec<HostId> = pairs.iter().map(|peer| peer.host).collect();
    for peer in pairs {
        tokio::spawn(rehandshake_on_relay(peer, live.clone()));
    }
    (asked, cursor, hosts)
}

/// Dispatch the queued start only while the pair still uses the relay that recovered.
pub(super) async fn rehandshake_on_relay(peer: Arc<Peer>, live: Arc<Live>) {
    // A direct candidate may have won while this start was queued. Order the check
    // and callback with endpoint moves so the relay does not restart a direct proof.
    let _turn = peer.publishing.lock().await;
    if peer
        .current_relay()
        .is_some_and(|(on, _)| Arc::ptr_eq(&on, &live))
    {
        let rehandshake = peer.rehandshake.clone();
        let _ = peer.engine_write(move || rehandshake()).await;
    }
}
