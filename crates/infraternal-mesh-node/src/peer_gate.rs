//! Which mesh peers this node accepts, decided by the host's own verified roster (U5 S3, #801).
//!
//! The type lives in this portable crate so every node shares one gate: the Linux node in the
//! mesh plugin and the generic engine node, `engine::node::Node` (the Mac node and any other
//! platform host built on it) filter with the same code (#876, D531). The mesh plugin
//! re-exports it as `infraternal_plugin_mesh::peer_gate`.
//!
//! The coordinator sends peers with their `WireGuard` keys. Under D491 the server is not
//! trusted for that list: it could add a peer, swap a peer's key, or keep a removed host. When
//! the infraternal agent holds a verified roster, it hands this plugin a [`PeerGate`]. Before a
//! configuration chunk reaches the node, [`PeerGate::filter`] drops every peer whose key the
//! roster does not list for a live host:
//!
//! - an added or updated peer with such a key is left out, and in a delta it is also removed,
//!   so a peer whose key the server swapped loses its old entry too;
//! - a `previous_key` (a rotation's overlap) that the roster no longer lists is cleared, so
//!   traffic moves to the peer's current key;
//! - names staged for a dropped peer are dropped with it.
//!
//! The gate answers per key from the roster view it reads at that moment; the agent swaps
//! nothing here. With no verified roster (no anchor yet), the agent's gate admits every key: an
//! exception that lasts until hosts can take an anchor through the join link (#801 L1, #994).

use std::sync::Arc;

use crate::dataplane::{Chunk, Config, PeerPolicy};
use crate::policy::model::PublicKey;

/// The check behind a [`PeerGate`]: `true` when a `WireGuard` key may be a peer.
type Admits = dyn Fn(&[u8; 32]) -> bool + Send + Sync;

/// Says whether a `WireGuard` key belongs to a live host in the verified roster.
///
/// Return `true` to accept. The closure must be cheap: it runs once per peer key in each chunk,
/// so it should be a map lookup on an already verified view, never a signature check.
#[derive(Clone)]
pub struct PeerGate(Arc<Admits>);

impl std::fmt::Debug for PeerGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerGate")
    }
}

impl PeerGate {
    /// A gate that accepts exactly the keys `admits` accepts.
    pub fn new(admits: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(admits))
    }

    /// Whether `key` may be a peer.
    #[must_use]
    pub fn admits(&self, key: &PublicKey) -> bool {
        (self.0)(&key.0)
    }

    /// Retain the current key and strip any retired overlap key. Return whether the
    /// retained policy changed, or `None` when the peer itself must leave.
    fn retain_policy(&self, policy: &mut PeerPolicy) -> Option<bool> {
        if !self.admits(&policy.peer.key) {
            return None;
        }
        let changed = policy
            .peer
            .previous_key
            .is_some_and(|key| !self.admits(&key));
        if changed {
            policy.peer.previous_key = None;
            policy.peer.previous_active = false;
        }
        Some(changed)
    }

    /// Remove retired keys from a complete configuration, including omitted delta peers.
    #[must_use]
    pub fn filter_config(&self, config: &mut Config) -> bool {
        let mut changed = false;
        config.peers.retain(|_, policy| {
            if let Some(stripped) = self.retain_policy(policy) {
                changed |= stripped;
                true
            } else {
                changed = true;
                false
            }
        });
        #[cfg(feature = "mesh-dns")]
        if changed {
            config
                .peer_names
                .retain(|id, _| config.peers.contains_key(id));
        }
        changed
    }

    /// Drop from `chunk` every peer the roster does not list; see the module docs. Returns how
    /// many peers were dropped, for the node's log line.
    pub fn filter(&self, chunk: &mut Chunk) -> usize {
        let delta = chunk.from_version.is_some();
        let mut dropped = Vec::new();
        for peers in [&mut chunk.upserted, &mut chunk.merged] {
            peers.retain(|node, policy| {
                if self.retain_policy(policy).is_none() {
                    dropped.push(*node);
                    return false;
                }
                true
            });
        }
        dropped.sort_unstable();
        dropped.dedup();
        #[cfg(feature = "mesh-dns")]
        for node in &dropped {
            chunk.peer_names.remove(node);
        }
        if delta {
            for node in &dropped {
                if !chunk.removed.contains(node) {
                    chunk.removed.push(*node);
                }
            }
        }
        dropped.len()
    }
}

/// The gate against chunks a hostile coordinator could send.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::dataplane::{DefaultPolicy, Peer, PeerNetworks};
    use crate::policy::model::{Addresses, NodeId};
    use std::collections::BTreeMap;

    /// The roster lists keys 1 and 2 only.
    fn gate() -> PeerGate {
        PeerGate::new(|key| matches!(key[0], 1 | 2))
    }

    /// Mesh addresses ending in `last`, for a test peer.
    fn addresses(last: u8) -> Addresses {
        Addresses {
            ipv4: format!("10.254.0.{last}").parse().unwrap(),
            ipv6: format!("fd01::{last}").parse().unwrap(),
        }
    }

    /// A peer policy for `WireGuard` key byte `key`, optionally replacing key byte `previous`.
    fn policy(key: u8, previous: Option<u8>) -> PeerPolicy {
        PeerPolicy {
            peer: Peer {
                key: PublicKey([key; 32]),
                previous_key: previous.map(|key| PublicKey([key; 32])),
                previous_active: previous.is_some(),
                addresses: addresses(key),
                endpoint: None,
                candidates: Vec::new(),
                ipv4_only: false,
                side_port: false,
            },
            inbound: crate::policy::rules::TrafficPolicy::All,
            outbound: crate::policy::rules::TrafficPolicy::All,
            access_ssh: None,
            networks: PeerNetworks::default(),
        }
    }

    /// The empty configuration used by gate fixtures.
    fn config() -> Config {
        Config {
            authority_epoch: None,
            rotation_operation: None,
            local_key: Some(PublicKey([9; 32])),
            server: None,
            node: NodeId(9),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            version: 2,
            addresses: addresses(9),
            default_policy: DefaultPolicy::Deny,
            exposure: None,
            peers: BTreeMap::new(),
            #[cfg(feature = "mesh-dns")]
            peer_names: BTreeMap::new(),
        }
    }

    /// A chunk carrying `config`'s header fields and no peer changes.
    fn header(config: &Config, from_version: Option<u64>) -> Chunk {
        Chunk {
            access_updates: Vec::new(),
            local_key: config.local_key,
            authority_epoch: config.authority_epoch.clone(),
            rotation_operation: config.rotation_operation.clone(),
            server: config.server,
            node: config.node,
            #[cfg(feature = "mesh-dns")]
            name: config.name.clone(),
            #[cfg(feature = "mesh-dns")]
            dns_suffix: config.dns_suffix.clone(),
            from_version,
            version: config.version,
            index: 0,
            last: false,
            addresses: config.addresses,
            default_policy: config.default_policy,
            exposure: config.exposure.clone(),
            upserted: BTreeMap::new(),
            merged: BTreeMap::new(),
            removed: Vec::new(),
            #[cfg(feature = "mesh-dns")]
            peer_names: BTreeMap::new(),
            #[cfg(feature = "mesh-dns")]
            removed_peer_names: Vec::new(),
        }
    }

    /// One last chunk after `from_version` (a snapshot when `None`): peers 1 and 3 upserted, 4
    /// merged, and 2 upserted with key 5 as its previous key; peer 3 also gets a name.
    fn chunk(from_version: Option<u64>) -> Chunk {
        let mut chunk = header(&config(), from_version);
        chunk.last = true;
        chunk.upserted.insert(NodeId(1), policy(1, None));
        chunk.upserted.insert(NodeId(3), policy(3, None));
        chunk.merged.insert(NodeId(4), policy(4, None));
        chunk.upserted.insert(NodeId(2), policy(2, Some(5)));
        #[cfg(feature = "mesh-dns")]
        chunk
            .peer_names
            .insert(NodeId(3), "added-by-server".to_owned());
        chunk
    }

    /// An installed host can lose its roster entry without any delta mentioning it.
    #[test]
    fn roster_removal_evicts_an_installed_peer_omitted_by_a_delta() {
        let mut applied = config();
        applied.peers.insert(NodeId(1), policy(1, None));
        applied.peers.insert(NodeId(3), policy(3, None));
        assert!(gate().filter_config(&mut applied));
        assert_eq!(
            applied.peers.keys().copied().collect::<Vec<_>>(),
            [NodeId(1)]
        );
    }

    /// A published rotation retires old primary and overlap keys in installed state.
    #[test]
    fn roster_rotation_evicts_the_retired_primary_and_overlap() {
        let mut applied = config();
        applied.peers.insert(NodeId(1), policy(1, None));
        applied.peers.insert(NodeId(2), policy(2, Some(1)));
        let rotated = PeerGate::new(|key| key == &[2; 32]);
        assert!(rotated.filter_config(&mut applied));
        assert!(!applied.peers.contains_key(&NodeId(1)));
        assert_eq!(applied.peers[&NodeId(2)].peer.previous_key, None);
        assert!(!applied.peers[&NodeId(2)].peer.previous_active);
    }

    /// A re-joining host applies a peer-free configuration, including before saved replay.
    #[test]
    fn roster_rejoin_clears_installed_and_saved_peers() {
        let mut saved = config();
        saved.peers.insert(NodeId(1), policy(1, Some(2)));
        let joining = PeerGate::new(|_| false);
        assert!(joining.filter_config(&mut saved));
        assert!(saved.peers.is_empty());
    }

    /// A snapshot keeps only roster peers; a previous key the roster no longer lists is
    /// cleared, and names of dropped peers go with them.
    #[test]
    fn a_snapshot_keeps_only_peers_the_roster_names() {
        let mut chunk = chunk(None);
        assert_eq!(gate().filter(&mut chunk), 2);
        assert_eq!(
            chunk.upserted.keys().copied().collect::<Vec<_>>(),
            [NodeId(1), NodeId(2)]
        );
        assert!(chunk.merged.is_empty());
        let renamed = &chunk.upserted[&NodeId(2)].peer;
        assert_eq!(renamed.previous_key, None);
        assert!(!renamed.previous_active);
        assert_eq!(chunk.removed, Vec::<NodeId>::new());
        #[cfg(feature = "mesh-dns")]
        assert!(chunk.peer_names.is_empty());
    }

    /// In a delta a dropped peer is also removed, so an entry whose key the server swapped does
    /// not keep its old, verified key either.
    #[test]
    fn a_delta_removes_the_peers_it_leaves_out() {
        let mut chunk = chunk(Some(1));
        assert_eq!(gate().filter(&mut chunk), 2);
        assert_eq!(chunk.removed, [NodeId(3), NodeId(4)]);
    }

    /// Mesh stages the predecessor as primary through keeper downtime. A
    /// peer one position behind must exclude the new key until roster sync.
    #[test]
    fn host_rotation_peer_keeps_old_key_until_it_verifies_the_new_one() {
        let node = NodeId(8);
        let mut overlap = chunk(Some(1));
        overlap.upserted.clear();
        overlap.merged.clear();
        let mut staged = policy(1, Some(3));
        staged.peer.previous_active = false;
        overlap.upserted.insert(node, staged);
        let mut retiring = overlap.clone();
        retiring.upserted.insert(node, policy(3, Some(1)));
        retiring
            .upserted
            .get_mut(&node)
            .unwrap()
            .peer
            .previous_active = false;

        assert_eq!(gate().filter(&mut overlap), 0);
        assert_eq!(overlap.upserted[&node].peer.key, PublicKey([1; 32]));
        assert_eq!(overlap.upserted[&node].peer.previous_key, None);

        let mut lagging = retiring.clone();
        assert_eq!(gate().filter(&mut lagging), 1);
        assert!(lagging.upserted.is_empty());
        assert!(lagging.removed.contains(&node));

        let synced = PeerGate::new(|key| key == &[3; 32]);
        assert_eq!(synced.filter(&mut retiring), 0);
        assert_eq!(retiring.upserted[&node].peer.key, PublicKey([3; 32]));
        assert_eq!(retiring.upserted[&node].peer.previous_key, None);
    }
}

/// What the gate costs per configuration chunk (#876, D531); run by hand, never in the gate.
#[cfg(test)]
#[path = "peer_gate_bench.rs"]
mod bench;
