//! Track which mesh peers need a new relay decision after a policy change.

use crate::{
    candidate_walks::active_peer_key,
    dataplane::{Config, Peer},
    peer_stats::CounterMap,
    policy::model::NodeId,
};
use infraternal_plugin_relay::wire::HostId;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

/// How long a pair may go without a handshake after its configuration was installed before
/// it is relayed: one `WireGuard` handshake attempt (5 s) plus a margin for the first retry.
pub const GRACE: Duration = Duration::from_millis(5_500);

/// Why a pair is relayed, for `mesh peers`, `relay status` and the logs (D285).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// No `WireGuard` handshake within [`GRACE`] of installing the peer.
    NoHandshake,
}

impl Reason {
    /// The plain sentence shown after "because".
    #[must_use]
    pub fn sentence(self) -> &'static str {
        match self {
            Self::NoHandshake => "no direct handshake within 5 seconds",
        }
    }
}

/// What the manager knows about one peer.
#[derive(Clone)]
pub struct Pair {
    /// The peer as its configuration was installed (endpoint, keys).
    pub peer: Peer,
    /// When that configuration was installed; a later handshake proves the direct path.
    pub installed: SystemTime,
    /// Set once the pair is relayed, with the reason.
    pub relayed: Option<Reason>,
    /// Bumped on every reinstall, so a stale deadline task does nothing.
    pub generation: u64,
}

/// Store the peer's coordinator node id in the last eight bytes of its path label.
/// Labels stay local. The relay sees only pair tokens.
#[must_use]
pub fn label(node: NodeId) -> HostId {
    let mut bytes = [0; 16];
    bytes[8..].copy_from_slice(&node.0.to_be_bytes());
    HostId(bytes)
}

/// Relay deadlines tied to the peer keys and authority in the last applied snapshot.
#[derive(Default)]
pub struct Schedule {
    /// Live pairs keyed by coordinator node id. Use the generation to reject stale work.
    pub pairs: BTreeMap<NodeId, Pair>,
    /// Advances on each reinstall so old deadlines cannot claim a new pair.
    generation: u64,
}

/// Shim releases and new deadlines from one installed snapshot.
#[derive(Default)]
pub struct Changes {
    /// Drop the old shims for these peers, including any setup still in flight.
    pub released: Vec<NodeId>,
    /// Schedule one check for each new pair and its generation.
    pub due: Vec<(NodeId, u64)>,
}

impl Schedule {
    /// Update the pairs after a successful policy install. Keep a working relay
    /// across candidate changes, and keep a live direct session across refreshes.
    pub fn apply(
        &mut self,
        config: &Config,
        started: SystemTime,
        current: SystemTime,
        counters: Option<&CounterMap>,
    ) -> Changes {
        let mut changes = Changes::default();
        let peers: BTreeMap<NodeId, &Peer> = config
            .peers
            .iter()
            .filter(|(_, policy)| policy.has_network_access())
            .map(|(node, policy)| (*node, &policy.peer))
            .collect();
        self.pairs.retain(|node, pair| {
            let Some(peer) = peers.get(node) else {
                // A judge may have inserted its shim but not marked this pair relayed yet.
                changes.released.push(*node);
                return false;
            };
            let same_keys = peer.key == pair.peer.key
                && peer.previous_key == pair.peer.previous_key
                && peer.previous_active == pair.peer.previous_active;
            let keep = if pair.relayed.is_some() {
                same_keys
            } else {
                **peer == pair.peer
                    || same_keys
                        && live_session(
                            counters.and_then(|counters| counters.get(&active_peer_key(peer))),
                            current,
                        )
            };
            if keep {
                pair.peer = (*peer).clone();
            } else {
                // Also retire a shim created by a judge that is still awaiting its relay.
                changes.released.push(*node);
            }
            keep
        });
        for (node, peer) in peers {
            if self.pairs.contains_key(&node) {
                continue;
            }
            self.generation += 1;
            let generation = self.generation;
            self.pairs.insert(
                node,
                Pair {
                    peer: peer.clone(),
                    installed: started,
                    relayed: None,
                    generation,
                },
            );
            changes.due.push((node, generation));
        }
        changes
    }
}

/// How long a `WireGuard` session stays usable after its handshake (`REJECT_AFTER_TIME`). A
/// changed pair whose session is younger than this still has its direct path.
const SESSION: Duration = Duration::from_secs(180);

/// Whether `counters` show a session with the peer younger than [`SESSION`] at `now`.
fn live_session(counters: Option<&crate::peer_stats::Counters>, now: SystemTime) -> bool {
    counters
        .filter(|counters| counters.handshake_secs != 0)
        .and_then(|counters| {
            std::time::UNIX_EPOCH.checked_add(Duration::from_secs(counters.handshake_secs))
        })
        .and_then(|handshake| now.duration_since(handshake).ok())
        .is_some_and(|age| age < SESSION)
}

#[cfg(test)]
mod tests {
    //! Session freshness for deadlines after a snapshot refresh.
    use super::*;

    /// Only a handshake in the last 180 seconds counts as a live session.
    #[test]
    fn a_live_session_is_a_handshake_younger_than_three_minutes() {
        let at = |secs| {
            std::time::UNIX_EPOCH
                .checked_add(Duration::from_secs(secs))
                .unwrap_or(std::time::UNIX_EPOCH)
        };
        let counters = |handshake_secs| crate::peer_stats::Counters {
            handshake_secs,
            ..crate::peer_stats::Counters::default()
        };
        assert!(live_session(Some(&counters(1_000)), at(1_100)));
        assert!(!live_session(Some(&counters(1_000)), at(1_180)));
        assert!(!live_session(Some(&counters(0)), at(100)));
        assert!(!live_session(None, at(100)));
        assert!(!live_session(Some(&counters(1_000)), at(900)));
    }
}
