//! Starts the relayed pairs' handshakes once a relay carries again after a network
//! change (#704).
//!
//! A recovery round's handshake leaves as soon as the node hears of the change, which
//! can be before a relay connection that outlived the outage carries anything again; it
//! is then lost, and a relay datagram is not sent again. The first datagram or
//! acknowledgement that arrives on a connection after a change shows that it carries
//! now, and the pairs on it get a fresh handshake at that moment, whatever the timing
//! of the change's notices.

use super::{HostId, Live, Peer, Session, Shared, live, read};
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// How often a connection watched after a change is looked at.
const POLL: Duration = Duration::from_millis(20);
/// How long after a change an arrival or a newly formed link still starts fresh
/// handshakes (J1487-3).
pub(super) const WATCH: Duration = Duration::from_secs(30);
/// The least time between two starts on one connection, so a network that keeps
/// changing cannot keep its pairs in handshakes.
const EVERY: Duration = Duration::from_secs(1);
/// The most pairs one start asks, taking turns: with [`EVERY`], at most this many
/// handshakes a second per connection.
const PAIRS: usize = 128;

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

/// What has arrived on `live` so far: every datagram of a QUIC connection,
/// acknowledgements included; the relayed datagrams and notices of a TCP one.
fn arrivals(live: &Live) -> u64 {
    match &live.client {
        Session::Quic(client) => client.connection().stats().udp_rx.datagrams,
        Session::Tcp(_) => live.arrived.load(Ordering::Relaxed),
    }
}

/// Watch every relay connection after each network change, for as long as the relay
/// paths run.
pub(super) async fn watch(shared: Arc<Shared>) {
    let mut changes = shared.network.subscribe();
    let mut watched: Vec<Watched> = Vec::new();
    // Per relay slot: when its pairs were last started, and the last pair then.
    let mut started: Vec<(Option<Instant>, Option<HostId>)> =
        vec![(None, None); shared.relays.len()];
    loop {
        tokio::select! {
            news = changes.changed() => {
                if news.is_err() {
                    return;
                }
                let noticed = Instant::now();
                let until = noticed + WATCH;
                for index in 0..shared.relays.len() {
                    let Some(live) = live(&shared, index) else {
                        continue;
                    };
                    let known = watched.iter_mut().find(|known| Arc::ptr_eq(&known.live, &live));
                    if let Some(known) = known {
                        (known.noticed, known.until) = (noticed, until);
                    } else {
                        let seen = arrivals(&live);
                        watched.push(Watched { live, seen, noticed, until });
                    }
                }
            }
            // sleep: the pace of the watch while a connection owes its first arrival.
            () = tokio::time::sleep(POLL), if !watched.is_empty() => {
                let now = Instant::now();
                watched.retain_mut(|known| {
                    let index = known.live.index;
                    let current = live(&shared, index)
                        .is_some_and(|live| Arc::ptr_eq(&live, &known.live));
                    // A connection that was replaced links its pairs again in `publish`,
                    // which starts fresh handshakes while `recently_changed` holds.
                    if now >= known.until || !current {
                        return false;
                    }
                    let seen = arrivals(&known.live);
                    if seen == known.seen {
                        return true;
                    }
                    let (last, cursor) = &mut started[index];
                    if last.is_some_and(|last| now.duration_since(last) < EVERY) {
                        // Keep `known.seen` unchanged while rate-limited so this arrival
                        // still fires once `EVERY` has elapsed (J1487-7).
                        return true;
                    }
                    known.seen = seen;
                    *last = Some(now);
                    let asked = start(&shared, &known.live, cursor);
                    report(index, now.duration_since(known.noticed), asked);
                    false
                });
            }
        }
    }
}

/// Say on standard error, which is the Mac node's log, that relay `index` carried again
/// `after` the latest change and that `asked` pairs got a handshake. The time is in Unix
/// milliseconds, to set beside the power events' times; at most one line per connection
/// per [`EVERY`].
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
/// this end starts, at most [`PAIRS`] of them, starting after `cursor`; return how many.
fn start(shared: &Shared, live: &Arc<Live>, cursor: &mut Option<HostId>) -> usize {
    let mut pairs: Vec<Arc<Peer>> = read(&shared.peers)
        .values()
        .filter(|peer| {
            let carried = read(&peer.active)
                .as_ref()
                .is_some_and(|(on, _)| Arc::ptr_eq(on, live));
            carried && (peer.both_start || shared.local < peer.key)
        })
        .cloned()
        .collect();
    if pairs.len() > PAIRS {
        pairs.sort_unstable_by_key(|peer| peer.host.0);
        let next = cursor.map_or(0, |after| {
            pairs.partition_point(|peer| peer.host.0 <= after.0)
        });
        let turn = next % pairs.len();
        pairs.rotate_left(turn);
        pairs.truncate(PAIRS);
        *cursor = pairs.last().map(|peer| peer.host);
    }
    let asked = pairs.len();
    for peer in pairs {
        let rehandshake = peer.rehandshake.clone();
        tokio::task::spawn_blocking(move || rehandshake());
    }
    asked
}
