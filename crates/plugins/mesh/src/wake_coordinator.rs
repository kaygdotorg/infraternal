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
        let mut next = Instant::now();
        loop {
            match notices.recv().await {
                Ok(wake) => {
                    let now = Instant::now();
                    if now >= next {
                        next = now + NODE_INTERVAL;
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
