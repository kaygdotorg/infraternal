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
    /// A tunnel check went unanswered on a previously two-way path.
    NoDirectAnswer,
    /// The relay became ready first during restart or network recovery.
    RecoveryRace,
}

impl Reason {
    /// The plain sentence shown after "because".
    #[must_use]
    pub fn sentence(self) -> &'static str {
        match self {
            Self::NoHandshake => "no direct handshake within 5 seconds",
            Self::NoDirectAnswer => "no answer on the direct path",
            Self::RecoveryRace => "relay ready first during path recovery",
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
    /// The one-shot install deadline has made its initial path decision for this generation.
    pub install_grace_elapsed: bool,
    /// Set when the relay is active. Clear on return to direct or when the registration is replaced.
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
    /// Kept pairs whose peer lists other direct addresses now: their relay paths, if
    /// any, must probe those without restarting the relay (#580).
    pub redirected: Vec<(NodeId, Peer)>,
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
                if peer.endpoint != pair.peer.endpoint || peer.candidates != pair.peer.candidates {
                    changes.redirected.push((*node, (*peer).clone()));
                }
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
                    install_grace_elapsed: false,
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

    /// J1481 finding 10: a relayed pair whose peer lists new candidate addresses is kept
    /// relayed and reported in `Changes::redirected` so its relay paths probe the new
    /// addresses without restarting the relay.
    #[test]
    fn a_relayed_pair_with_new_addresses_is_redirected() {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        let peer_a = Peer {
            key: crate::policy::model::PublicKey([2_u8; 32]),
            previous_key: None,
            previous_active: false,
            addresses: crate::policy::model::Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 2),
                ipv6: Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2),
            },
            endpoint: Some(SocketAddr::from(([198, 51, 100, 2], 51820))),
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let mut peer_b = peer_a.clone();
        peer_b.candidates = vec![SocketAddr::from(([192, 0, 2, 9], 51820))];

        let now = SystemTime::now();
        let mut schedule = Schedule::default();
        schedule.pairs.insert(
            NodeId(2),
            Pair {
                peer: peer_a,
                installed: now,
                install_grace_elapsed: true,
                relayed: Some(Reason::NoHandshake),
                generation: 1,
            },
        );
        let mut peers = BTreeMap::new();
        peers.insert(
            NodeId(2),
            crate::dataplane::PeerPolicy {
                peer: peer_b,
                inbound: crate::policy::rules::TrafficPolicy::All,
                outbound: crate::policy::rules::TrafficPolicy::All,
                access_ssh: None,
                networks: crate::dataplane::PeerNetworks::default(),
            },
        );
        let config = Config {
            local_key: None,
            server: None,
            authority_epoch: None,
            rotation_operation: None,
            node: NodeId(1),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: String::new(),
            version: 1,
            addresses: crate::policy::model::Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, 1),
                ipv6: Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 1),
            },
            default_policy: crate::dataplane::DefaultPolicy::Allow,
            exposure: None,
            peers,
            #[cfg(feature = "mesh-dns")]
            peer_names: BTreeMap::new(),
        };

        let changes = schedule.apply(&config, now, now, None);
        assert_eq!(changes.released, Vec::<NodeId>::new());
        let redirected: Vec<_> = changes.redirected.iter().map(|(node, _)| *node).collect();
        assert_eq!(redirected, vec![NodeId(2)]);
        assert_eq!(
            schedule.pairs.get(&NodeId(2)).and_then(|pair| pair.relayed),
            Some(Reason::NoHandshake)
        );
    }
}
