//! Host network-change and power-state event bus shared by the infraternal agent,
//! the mesh node, and recovery slices (#580).
//!
//! When a host wakes from sleep or its addresses, routes, links, or system network
//! path change, several subsystems need to react at once:
//! - the infraternal agent drops a stale server link and dials again instead of
//!   waiting for transport timers;
//! - recovery rounds (Slice B) re-ask configured peers over their current paths;
//! - relayed recovery (Slice R) replaces relay connections and starts handshakes
//!   for links formed shortly after a change;
//! - direct-path probes (Slice D) discard proofs older than the change and clear
//!   per-address back-off;
//! - relay-at-once policy (Slice C) checks waiting pairs and forgets remembered
//!   relays when the host's source address changed.
//!
//! Each runtime creates its own [`NetworkChanges`] bus (no process-wide global),
//! so parallel tests and isolated network namespaces never observe each other's
//! events. Every published event carries a strictly increasing `generation` counter,
//! a monotonic timestamp, and a wall-clock timestamp so consumers can compare work
//! against the latest change without clock skew races.

#[cfg(any(test, feature = "native-wire"))]
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};
#[cfg(any(test, feature = "native-wire"))]
use tokio::{sync::broadcast, time::Instant};

/// Number of buffered events per subscriber before slow receivers observe lag.
#[cfg(any(test, feature = "native-wire"))]
const CHANNEL_CAPACITY: usize = 64;

/// Why the host's network or power state changed (#580).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkChangeKind {
    /// The host is about to sleep.
    Sleep,
    /// The host woke from sleep.
    Wake,
    /// An interface, address, route, or system network path changed.
    ///
    /// `source_changed` is `true` when the host's own source address or primary
    /// egress route changed (as opposed to an unrelated route or a path notice
    /// whose source address is unchanged).
    NetworkChange {
        /// Whether the host's own source address changed.
        source_changed: bool,
    },
}

impl NetworkChangeKind {
    /// Whether this event should trigger immediate link and peer recovery.
    ///
    /// `Sleep` is informational (for sleep/wake tracking) and does not trigger
    /// recovery; `Wake` and `NetworkChange` do.
    #[must_use]
    pub const fn is_recovery_trigger(self) -> bool {
        matches!(self, Self::Wake | Self::NetworkChange { .. })
    }

    /// Whether this event reports a changed local source address.
    #[must_use]
    pub const fn source_changed(self) -> bool {
        matches!(
            self,
            Self::NetworkChange {
                source_changed: true
            }
        )
    }
}

/// One published host network or power event (#580).
#[cfg(any(test, feature = "native-wire"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkChange {
    /// Strictly increasing sequence number for this bus, starting at 1.
    ///
    /// Consumers can compare generations to ignore proofs or handshakes that
    /// started before a newer network change.
    pub generation: u64,
    /// What changed.
    pub kind: NetworkChangeKind,
    /// Monotonic time when the event was recorded (follows Tokio paused time in tests).
    pub at: Instant,
    /// Wall-clock time when the event was recorded, for comparing against
    /// handshake timestamps and `mesh status` measurements.
    pub wall_at: SystemTime,
}

/// Latest snapshots kept alongside the broadcast channel so late subscribers or
/// lagged receivers can still inspect the most recent change.
#[cfg(any(test, feature = "native-wire"))]
#[derive(Default)]
struct Snapshot {
    latest: Option<NetworkChange>,
    latest_change: Option<NetworkChange>,
    latest_source_change: Option<NetworkChange>,
}

/// Shared backing state for [`NetworkChanges`] and [`NetworkChangeReceiver`].
#[cfg(any(test, feature = "native-wire"))]
struct Inner {
    generation: AtomicU64,
    sender: broadcast::Sender<NetworkChange>,
    snapshot: Mutex<Snapshot>,
}

/// Cloneable publish/subscribe bus for host network-change and power events (#580).
///
/// Create one per agent or test fixture with [`NetworkChanges::new`]. Publishers
/// call [`NetworkChanges::publish`] (or [`NetworkChanges::publish_at`] in
/// deterministic tests); subscribers call [`NetworkChanges::subscribe`].
#[cfg(any(test, feature = "native-wire"))]
#[derive(Clone)]
pub struct NetworkChanges {
    inner: Arc<Inner>,
}

#[cfg(any(test, feature = "native-wire"))]
impl Default for NetworkChanges {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "native-wire"))]
impl std::fmt::Debug for NetworkChanges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkChanges")
            .field("generation", &self.generation())
            .field("latest", &self.latest())
            .finish()
    }
}

#[cfg(any(test, feature = "native-wire"))]
impl NetworkChanges {
    /// Create a new isolated network-change event bus with generation 0.
    #[must_use]
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(CHANNEL_CAPACITY);
        Self {
            inner: Arc::new(Inner {
                generation: AtomicU64::new(0),
                sender,
                snapshot: Mutex::new(Snapshot::default()),
            }),
        }
    }

    /// Publish an event stamped with the current monotonic and wall clocks.
    #[allow(clippy::must_use_candidate)]
    pub fn publish(&self, kind: NetworkChangeKind) -> NetworkChange {
        #[cfg(all(feature = "upstream-dns", not(test)))]
        if kind.is_recovery_trigger() {
            crate::upstream_dns::invalidate();
        }
        self.publish_at(kind, Instant::now(), SystemTime::now())
    }

    /// Publish an event with explicit timestamps, for deterministic tests.
    #[allow(clippy::must_use_candidate)]
    pub fn publish_at(
        &self,
        kind: NetworkChangeKind,
        at: Instant,
        wall_at: SystemTime,
    ) -> NetworkChange {
        let mut snapshot = self
            .inner
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let generation = self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let event = NetworkChange {
            generation,
            kind,
            at,
            wall_at,
        };
        snapshot.latest = Some(event);
        if kind.is_recovery_trigger() {
            snapshot.latest_change = Some(event);
        }
        if kind.source_changed() {
            snapshot.latest_source_change = Some(event);
        }
        let _ = self.inner.sender.send(event);
        drop(snapshot);
        event
    }

    /// Subscribe to future events published on this bus.
    #[must_use]
    pub fn subscribe(&self) -> NetworkChangeReceiver {
        NetworkChangeReceiver {
            receiver: self.inner.sender.subscribe(),
            inner: Arc::clone(&self.inner),
        }
    }

    /// Current generation number (`0` before any event has been published).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// The most recent event of any kind published on this bus.
    #[must_use]
    pub fn latest(&self) -> Option<NetworkChange> {
        self.inner
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest
    }

    /// The most recent recovery-triggering event (`Wake` or `NetworkChange`),
    /// ignoring `Sleep`.
    #[must_use]
    pub fn latest_change(&self) -> Option<NetworkChange> {
        self.inner
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest_change
    }

    /// The most recent `NetworkChange { source_changed: true }` event.
    #[must_use]
    pub fn latest_source_change(&self) -> Option<NetworkChange> {
        self.inner
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest_source_change
    }

    /// Whether a recovery-triggering event (`Wake` or `NetworkChange`) occurred
    /// at or within `window` before `now`.
    #[must_use]
    pub fn changed_within(&self, now: Instant, window: Duration) -> bool {
        self.latest_change()
            .is_some_and(|event| now.saturating_duration_since(event.at) <= window)
    }
}

/// Subscriber handle returned by [`NetworkChanges::subscribe`].
#[cfg(any(test, feature = "native-wire"))]
pub struct NetworkChangeReceiver {
    receiver: broadcast::Receiver<NetworkChange>,
    inner: Arc<Inner>,
}

#[cfg(any(test, feature = "native-wire"))]
impl NetworkChangeReceiver {
    /// Wait for the next published event.
    ///
    /// If this receiver fell behind a burst of more than 64 events, it skips the
    /// dropped prefix and returns the next buffered event rather than ending.
    /// Returns `None` only when all [`NetworkChanges`] publishers have been dropped.
    pub async fn recv(&mut self) -> Option<NetworkChange> {
        loop {
            match self.receiver.recv().await {
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// Receive the next buffered event without waiting, skipping any lag notice.
    pub fn try_recv(&mut self) -> Option<NetworkChange> {
        loop {
            match self.receiver.try_recv() {
                Ok(event) => return Some(event),
                Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(
                    broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed,
                ) => return None,
            }
        }
    }

    /// Current generation number on the bus (`0` before any event).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// The most recent event of any kind published on the bus.
    #[must_use]
    pub fn latest(&self) -> Option<NetworkChange> {
        self.inner
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest
    }

    /// The most recent recovery-triggering event (`Wake` or `NetworkChange`).
    #[must_use]
    pub fn latest_change(&self) -> Option<NetworkChange> {
        self.inner
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest_change
    }
}

/// Unit tests for [`NetworkChanges`] generation, lag recovery and monotonic windows.
#[cfg(test)]
mod tests {
    use super::*;

    /// Publishing increments generation, updates latest snapshots, and delivers to all subscribers.
    #[tokio::test]
    async fn publish_increments_generation_and_notifies_subscribers() {
        let bus = NetworkChanges::new();
        assert_eq!(bus.generation(), 0);
        assert_eq!(bus.latest(), None);
        assert_eq!(bus.latest_change(), None);

        let mut rx_a = bus.subscribe();
        let mut rx_b = bus.subscribe();

        let sleep = bus.publish(NetworkChangeKind::Sleep);
        assert_eq!(sleep.generation, 1);
        assert!(!sleep.kind.is_recovery_trigger());
        assert_eq!(bus.latest(), Some(sleep));
        assert_eq!(bus.latest_change(), None);

        let wake = bus.publish(NetworkChangeKind::Wake);
        assert_eq!(wake.generation, 2);
        assert!(wake.kind.is_recovery_trigger());
        assert_eq!(bus.latest_change(), Some(wake));
        assert_eq!(bus.latest_source_change(), None);

        let src = bus.publish(NetworkChangeKind::NetworkChange {
            source_changed: true,
        });
        assert_eq!(src.generation, 3);
        assert!(src.kind.is_recovery_trigger());
        assert!(src.kind.source_changed());
        assert_eq!(bus.latest_change(), Some(src));
        assert_eq!(bus.latest_source_change(), Some(src));

        assert_eq!(rx_a.recv().await, Some(sleep));
        assert_eq!(rx_a.recv().await, Some(wake));
        assert_eq!(rx_a.recv().await, Some(src));
        assert_eq!(rx_b.recv().await, Some(sleep));
        assert_eq!(rx_b.recv().await, Some(wake));
        assert_eq!(rx_b.recv().await, Some(src));
    }

    /// A receiver that falls behind more than the channel capacity skips the lost prefix and keeps reading.
    #[tokio::test]
    async fn lagged_receiver_recovers_to_latest_buffered_events() {
        let bus = NetworkChanges::new();
        let mut rx = bus.subscribe();

        for _ in 0..(CHANNEL_CAPACITY + 10) {
            bus.publish(NetworkChangeKind::NetworkChange {
                source_changed: false,
            });
        }
        let last = bus.publish(NetworkChangeKind::Wake);

        let first_seen = rx.recv().await.expect("receiver survives lag");
        assert!(first_seen.generation > 1);
        let mut seen = first_seen;
        while let Some(next) = rx.try_recv() {
            seen = next;
        }
        assert_eq!(seen, last);
    }

    /// `changed_within` checks only recovery-triggering events against the monotonic window.
    #[test]
    fn changed_within_uses_monotonic_window() {
        let bus = NetworkChanges::new();
        let start = Instant::now();
        let wall = SystemTime::now();
        assert!(!bus.changed_within(start, Duration::from_secs(30)));

        bus.publish_at(NetworkChangeKind::Sleep, start, wall);
        assert!(!bus.changed_within(start, Duration::from_secs(30)));

        bus.publish_at(
            NetworkChangeKind::NetworkChange {
                source_changed: false,
            },
            start,
            wall,
        );
        assert!(bus.changed_within(start, Duration::from_secs(30)));
        assert!(bus.changed_within(start + Duration::from_secs(30), Duration::from_secs(30)));
        assert!(!bus.changed_within(
            start + Duration::from_secs(30) + Duration::from_millis(1),
            Duration::from_secs(30)
        ));
    }
}
