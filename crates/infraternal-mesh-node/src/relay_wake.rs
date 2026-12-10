//! Resolve a coordinator relay wake from the keys both peers already know (D313).

use crate::{
    dataplane::{Config, PeerPolicy},
    policy::model::{NodeId, PublicKey},
};
use aws_lc_rs::digest::{Context, SHA256};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

/// The least time between two wakes one device sends. Above the coordinator's steady
/// per-node interval (250 ms), so a device that relays several peers at once never has a
/// wake dropped for coming too soon (#837).
pub const WAKE_SPACING: Duration = Duration::from_millis(300);

/// The wakes a device still owes, sent one per [`WAKE_SPACING`].
///
/// A device relays all its unreachable peers in the same moment (they share one install
/// grace), and on a new control link it asks again for every pair still waiting. Each
/// peer appears once in the queue however often it is asked for. The pacer holds no
/// timer: the owner sleeps until [`Self::next_due`] and then calls [`Self::pop`].
#[derive(Debug, Default)]
pub struct WakePacer {
    /// Peers to wake, oldest first, each at most once.
    queue: VecDeque<NodeId>,
    /// No wake may go before this instant; `None` before the first.
    ready_at: Option<Instant>,
}

impl WakePacer {
    /// Queue a wake for `node`, unless one is already queued.
    pub fn push(&mut self, node: NodeId) {
        if !self.queue.contains(&node) {
            self.queue.push_back(node);
        }
    }

    /// Forget a queued wake for a peer that left the policy.
    pub fn remove(&mut self, node: NodeId) {
        self.queue.retain(|queued| *queued != node);
    }

    /// When the next wake may go, or `None` with nothing queued.
    #[must_use]
    pub fn next_due(&self, now: Instant) -> Option<Instant> {
        (!self.queue.is_empty()).then(|| self.ready_at.map_or(now, |ready| ready.max(now)))
    }

    /// Take the next wake if it may go at `now`, and start the spacing for the one after.
    pub fn pop(&mut self, now: Instant) -> Option<NodeId> {
        if self.ready_at.is_some_and(|ready| ready > now) {
            return None;
        }
        let node = self.queue.pop_front()?;
        self.ready_at = Some(now + WAKE_SPACING);
        Some(node)
    }
}

/// Derive the same selector at either end without putting a host ID on the wire.
///
/// This is a routing hint, not a credential. The coordinator admits the sender by its
/// authenticated connection and checks the current access view before forwarding.
#[must_use]
pub fn pair_selector(local: PublicKey, remote: PublicKey) -> [u8; 16] {
    let (first, second) = if local.0 < remote.0 {
        (local, remote)
    } else {
        (remote, local)
    };
    let mut digest = Context::new(&SHA256);
    digest.update(b"infraternal coordinator relay wake v1");
    digest.update(&first.0);
    digest.update(&second.0);
    let mut selector = [0; 16];
    selector.copy_from_slice(&digest.finish().as_ref()[..16]);
    selector
}

/// Resolve only a peer covered by the currently applied access view.
///
/// A key rotation needs no grace for this message. A stale selector is silently
/// discarded, while each active node can still initiate its own relay request.
#[must_use]
pub fn allowed_peer(config: &Config, selector: [u8; 16]) -> Option<(NodeId, &PeerPolicy)> {
    let local = config.local_key?;
    config.peers.iter().find_map(|(node, policy)| {
        (policy.has_network_access() && pair_selector(local, policy.peer.active_key()) == selector)
            .then_some((*node, policy))
    })
}

#[cfg(test)]
mod tests {
    //! A pair selector depends on both keys and matches across both endpoints.
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::policy::rules::TrafficPolicy;

    /// Two peers relayed in the same moment, as kayg's phone relayed ssh and mbp 2 ms apart
    /// on 2026-12-10, both get a wake, spaced wider than the coordinator's per-node interval.
    #[test]
    fn peers_relayed_together_are_all_woken_in_turn() {
        let start = Instant::now();
        let mut pacer = WakePacer::default();
        pacer.push(NodeId(2));
        pacer.push(NodeId(8));
        pacer.push(NodeId(2));
        assert_eq!(pacer.next_due(start), Some(start));
        assert_eq!(pacer.pop(start), Some(NodeId(2)));
        assert_eq!(pacer.pop(start), None, "the second waits for the spacing");
        let next = pacer.next_due(start).unwrap();
        assert!(next - start >= Duration::from_millis(250));
        assert_eq!(pacer.pop(next), Some(NodeId(8)));
        assert_eq!(
            pacer.pop(next + WAKE_SPACING),
            None,
            "a repeated ask is sent once"
        );
        assert_eq!(pacer.next_due(next), None);
    }

    /// A new control link asks again for every pair still waiting; a peer that left the
    /// policy meanwhile is not woken.
    #[test]
    fn a_new_link_asks_again_and_a_removed_peer_is_skipped() {
        let start = Instant::now();
        let mut pacer = WakePacer::default();
        pacer.push(NodeId(2));
        assert_eq!(pacer.pop(start), Some(NodeId(2)));
        // The wake found no link. The link comes up later and asks again for both.
        let later = start + Duration::from_secs(10);
        pacer.push(NodeId(2));
        pacer.push(NodeId(8));
        pacer.remove(NodeId(8));
        assert_eq!(pacer.next_due(later), Some(later));
        assert_eq!(pacer.pop(later), Some(NodeId(2)));
        assert_eq!(pacer.next_due(later), None);
    }

    /// Endpoints agree on the selector and reject selectors for rekeyed pairs.
    #[test]
    fn selector_changes_when_either_key_changes() {
        let a = PublicKey([1; 32]);
        let b = PublicKey([2; 32]);
        let c = PublicKey([3; 32]);
        assert_eq!(pair_selector(a, b), pair_selector(b, a));
        assert_ne!(pair_selector(a, b), pair_selector(a, c));
        assert_ne!(pair_selector(a, b), pair_selector(c, b));
    }

    /// A selector gives no authority after losing the last active grant.
    #[test]
    fn a_selector_does_not_survive_an_access_revocation() {
        let a = PublicKey([1; 32]);
        let b = PublicKey([2; 32]);
        let peer = NodeId(2);
        let selector = pair_selector(a, b);
        let mut config: Config = serde_json::from_value(serde_json::json!({
            "local_key": a,
            "node": 1,
            "version": 7,
            "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd01::1"},
            "default_policy": "Deny",
            "peers": {
                "2": {
                    "peer": {"key": b, "addresses": {"ipv4": "10.254.0.2", "ipv6": "fd01::2"}},
                    "inbound": "None",
                    "outbound": "All",
                },
            },
        }))
        .unwrap();
        assert_eq!(
            allowed_peer(&config, selector).map(|(peer, _)| peer),
            Some(peer)
        );
        config.peers.get_mut(&peer).unwrap().outbound = TrafficPolicy::None;
        assert!(allowed_peer(&config, selector).is_none());
    }
}
