//! Measures what the roster peer gate adds to one configuration chunk (#876, D531).
//!
//! The gate runs only when the coordinator sends a chunk, when a node restores, and when the
//! roster changes. Nothing runs per packet or per connection. This harness times
//! [`PeerGate::filter`] on a full snapshot of 1, 100 and 1,000 peers that are all admitted (the
//! common case: the chunk is cloned and filtered, and nothing is dropped). The gate reads a
//! key set behind a read lock, the same shape as the agent's gate (a `watch` borrow, then one
//! hash lookup on the verified roster view).
//!
//! It is `#[ignore]`d: timings belong in a measurement run, not in the test gate. Run it with
//! `cargo test -p infraternal-mesh-node --release peer_gate::bench -- --ignored --nocapture`.
//! Each line reports the median of 31 runs of the filter, in nanoseconds per chunk and per peer.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::PeerGate;
use crate::dataplane::{Chunk, DefaultPolicy, Peer, PeerNetworks, PeerPolicy};
use crate::policy::model::{Addresses, NodeId, PublicKey};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// A snapshot chunk with `peers` peers, keyed `0..peers`.
fn chunk(peers: u32) -> Chunk {
    let addresses = Addresses {
        ipv4: "10.254.0.1".parse().unwrap(),
        ipv6: "fd01::1".parse().unwrap(),
    };
    let upserted = (0..peers)
        .map(|index| {
            let mut key = [0_u8; 32];
            key[..4].copy_from_slice(&index.to_le_bytes());
            let policy = PeerPolicy {
                peer: Peer {
                    key: PublicKey(key),
                    previous_key: None,
                    previous_active: false,
                    addresses,
                    endpoint: None,
                    candidates: Vec::new(),
                    ipv4_only: false,
                    side_port: false,
                },
                inbound: crate::policy::rules::TrafficPolicy::All,
                outbound: crate::policy::rules::TrafficPolicy::All,
                access_ssh: None,
                networks: PeerNetworks::default(),
            };
            (NodeId(u64::from(index) + 10), policy)
        })
        .collect();
    Chunk {
        access_updates: Vec::new(),
        local_key: Some(PublicKey([0xff; 32])),
        authority_epoch: None,
        rotation_operation: None,
        server: None,
        node: NodeId(1),
        #[cfg(feature = "mesh-dns")]
        name: None,
        #[cfg(feature = "mesh-dns")]
        dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
        from_version: None,
        version: 1,
        index: 0,
        last: true,
        addresses,
        default_policy: DefaultPolicy::Deny,
        exposure: None,
        upserted,
        merged: BTreeMap::new(),
        removed: Vec::new(),
        #[cfg(feature = "mesh-dns")]
        peer_names: BTreeMap::new(),
        #[cfg(feature = "mesh-dns")]
        removed_peer_names: Vec::new(),
    }
}

/// A gate that admits every key of `chunk`, read through a lock like the agent's view.
fn admitting(chunk: &Chunk) -> PeerGate {
    let keys: HashSet<[u8; 32]> = chunk
        .upserted
        .values()
        .map(|policy| policy.peer.key.0)
        .collect();
    let view = Arc::new(RwLock::new(keys));
    PeerGate::new(move |key| view.read().unwrap().contains(key))
}

/// The median of `runs` timings of `work`, in nanoseconds.
fn median_nanos(runs: usize, mut work: impl FnMut()) -> u128 {
    let mut samples: Vec<u128> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            work();
            start.elapsed().as_nanos()
        })
        .collect();
    samples.sort_unstable();
    samples[runs / 2]
}

/// Print the filter cost, and the clone every chunk pays anyway, for 1, 100 and 1,000 peers.
#[test]
#[ignore = "measurement harness; run by hand with --ignored --nocapture"]
fn peer_gate_filter_cost_per_chunk() {
    for peers in [1_u32, 100, 1_000] {
        let base = chunk(peers);
        let gate = admitting(&base);
        let clone_only = median_nanos(31, || {
            std::hint::black_box(base.clone());
        });
        let gated = median_nanos(31, || {
            let mut chunk = base.clone();
            let dropped = gate.filter(&mut chunk);
            assert_eq!(dropped, 0);
            std::hint::black_box(chunk);
        });
        let filter = gated.saturating_sub(clone_only);
        println!(
            "peer_gate peers={peers} clone_ns={clone_only} clone+filter_ns={gated} filter_ns={filter} filter_ns_per_peer={}",
            filter / u128::from(peers)
        );
    }
}
