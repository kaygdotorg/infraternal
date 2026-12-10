//! Route a private mesh wake over the enrolled node channels (D313).

use crate::store::Store;
use infraternal_plugin_api::node_channel::NodeChannel;
use infraternal_protocol::RelayWake;
use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::{
    sync::broadcast::error::RecvError,
    time::{Instant, timeout},
};

/// A node can wake four pairs in a second. Separate pair buckets also suppress duplicate notices.
const NODE_INTERVAL: Duration = Duration::from_millis(250);
/// Wakes a node may send at once before the steady rate applies. A node relays all its
/// unreachable peers in the same moment; a strict interval forwarded the first and dropped
/// the rest, which left those pairs waiting for good (#837).
const NODE_BURST: u32 = 4;
/// Minimum delay between forwarded notices for the same pair.
const PAIR_INTERVAL: Duration = Duration::from_millis(500);
/// Number of expiry slots shared among pairs in the rate table.
const BUCKETS: usize = 1024;

/// Active authenticated channels and a fixed-size rate table that holds no pair identifiers.
#[derive(Default)]
pub(crate) struct Coordinator {
    channels: Mutex<HashMap<String, Arc<dyn NodeChannel>>>,
    pairs: Mutex<PairBudget>,
}

/// Only expiry times are retained. A collision conservatively shares the limit.
struct PairBudget {
    index: RandomState,
    until: [Option<Instant>; BUCKETS],
}

impl Default for PairBudget {
    fn default() -> Self {
        Self {
            index: RandomState::new(),
            until: [None; BUCKETS],
        }
    }
}

/// One node's wake allowance: up to [`NODE_BURST`] at once, refilled one per
/// [`NODE_INTERVAL`], so the steady rate stays four a second.
struct NodeBudget {
    /// Wakes the node may send now.
    tokens: u32,
    /// The instant the allowance was last brought up to date.
    refilled: Instant,
}

impl NodeBudget {
    /// A full allowance.
    fn new(now: Instant) -> Self {
        Self {
            tokens: NODE_BURST,
            refilled: now,
        }
    }

    /// Spend one wake if the allowance has one. The clock is read only on a request.
    fn allow(&mut self, now: Instant) -> bool {
        let interval = NODE_INTERVAL.as_nanos();
        let earned = now.saturating_duration_since(self.refilled).as_nanos() / interval;
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(earned).min(NODE_BURST);
            self.refilled = if self.tokens == NODE_BURST {
                now
            } else {
                self.refilled + NODE_INTERVAL * earned
            };
        }
        if self.tokens == 0 {
            return false;
        }
        if self.tokens == NODE_BURST {
            // A full allowance earns nothing, so the refill clock starts at this spend;
            // otherwise time spent full would refill a token right after the burst.
            self.refilled = now;
        }
        self.tokens -= 1;
        true
    }
}

impl PairBudget {
    /// Allow the first wake in a window. The clock is read only on a request.
    fn allow(&mut self, selector: [u8; 16], now: Instant) -> bool {
        let index =
            usize::try_from(self.index.hash_one(selector) % BUCKETS as u64).unwrap_or_default();
        let until = &mut self.until[index];
        if until.is_some_and(|until| until > now) {
            return false;
        }
        *until = Some(now + PAIR_INTERVAL);
        true
    }
}

impl Coordinator {
    /// Subscribe for as long as this admission is active. Nothing wakes the worker when idle.
    pub(crate) async fn run(self: Arc<Self>, store: Store, channel: Arc<dyn NodeChannel>) {
        let Some(mut notices) = channel.relay_wakes() else {
            return std::future::pending().await;
        };
        lock(&self.channels).insert(channel.id().to_owned(), channel.clone());
        let _binding = Binding {
            coordinator: &self,
            channel: &channel,
        };
        let mut budget = NodeBudget::new(Instant::now());
        loop {
            match notices.recv().await {
                Ok(wake) => {
                    if budget.allow(Instant::now()) {
                        // A slow policy store or recipient must not queue old wakes indefinitely.
                        let _ = timeout(PAIR_INTERVAL, self.forward(&store, &*channel, wake)).await;
                    }
                }
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            }
        }
    }

    /// Ignore absent, denied and offline peers identically. The sender never gets a result.
    async fn forward(&self, store: &Store, sender: &dyn NodeChannel, wake: RelayWake) {
        let Some(source) = store.node_for_host(sender.id()).await else {
            return;
        };
        let Ok(config) = store.config(source).await else {
            return;
        };
        let Some((peer, _)) = infraternal_mesh_node::relay_wake::allowed_peer(&config, wake.pair)
        else {
            return;
        };
        if !lock(&self.pairs).allow(wake.pair, Instant::now()) {
            return;
        }
        let Some(host) = store.host_for_node(peer).await else {
            return;
        };
        let channel = lock(&self.channels).get(&host).cloned();
        if let Some(channel) = channel {
            let _ = channel.relay_wake(wake).await;
        }
    }
}

/// Remove a cancelled binding without deleting a replacement for the same enrolled host.
struct Binding<'a> {
    coordinator: &'a Coordinator,
    channel: &'a Arc<dyn NodeChannel>,
}

impl Drop for Binding<'_> {
    fn drop(&mut self) {
        let mut channels = lock(&self.coordinator.channels);
        if channels
            .get(self.channel.id())
            .is_some_and(|current| Arc::ptr_eq(current, self.channel))
        {
            channels.remove(self.channel.id());
        }
    }
}

/// Preserve cancellation cleanup even if a worker panicked while holding this lock.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    //! Time windows apply only when a notice arrives.

    use super::*;

    /// Wakes a node sends together all pass, up to the burst, and the steady rate after it
    /// stays four a second (#837: the phone relayed two peers 2 ms apart).
    #[test]
    fn a_burst_of_wakes_passes_and_the_steady_rate_holds() {
        let start = Instant::now();
        let mut budget = NodeBudget::new(start);
        let at = start + Duration::from_millis(2);
        assert!((0..NODE_BURST).all(|_| budget.allow(at)), "a burst passes");
        assert!(!budget.allow(at), "past the burst, the node waits");
        assert!(budget.allow(at + NODE_INTERVAL));
        assert!(!budget.allow(at + NODE_INTERVAL));
        let second = at + Duration::from_secs(1) + NODE_INTERVAL;
        let passed = (0..10).filter(|_| budget.allow(second)).count();
        assert_eq!(
            passed, 4,
            "one second refills four wakes, never more than the burst"
        );
    }

    /// Time spent with a full allowance earns nothing: a burst late in an interval is not
    /// followed by a fifth wake a moment later.
    #[test]
    fn an_idle_allowance_never_passes_more_than_the_burst() {
        let start = Instant::now();
        let mut budget = NodeBudget::new(start);
        let late = start + NODE_INTERVAL - Duration::from_millis(1);
        assert!((0..NODE_BURST).all(|_| budget.allow(late)));
        assert!(
            !budget.allow(start + NODE_INTERVAL),
            "no fifth wake 1 ms later"
        );
        assert!(
            budget.allow(late + NODE_INTERVAL),
            "one interval after the burst refills one"
        );
    }

    /// A second notice for a pair cannot extend or bypass its rate window.
    #[test]
    fn repeated_wakes_share_one_pair_budget() {
        let mut budget = PairBudget::default();
        let now = Instant::now();
        assert!(budget.allow([7; 16], now));
        assert!(!budget.allow([7; 16], now + NODE_INTERVAL));
        assert!(budget.allow([7; 16], now + PAIR_INTERVAL));
    }
}
