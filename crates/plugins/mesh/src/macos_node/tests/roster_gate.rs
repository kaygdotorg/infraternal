//! The Mac node accepts only the peers its host's verified roster lists (#876, D531, U5 S3).
//!
//! These drive the generic node with the Mac host and a recording worker, so no utun or root
//! is needed. The gate here is a plain key set; the infraternal agent passes one backed by
//! `host_roster::admits_peer`, whose own tests cover the fresh, restarted and reset host.

use super::{
    AUTHORITY_EPOCH_A, Node, PUBLIC_STATE, SavedState, chunks_with_epoch, config,
    read_public_state, recording_worker, route_addresses, test_directory, write_public_state,
};
use crate::{
    dataplane::{Config, Identity, PeerPolicy},
    peer_gate::PeerGate,
    policy::model::{Addresses, NodeId, PublicKey},
};
use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    path::Path,
    sync::{Arc, Mutex},
};

/// The key of the peer the roster lists (the fixture's own peer, node 4).
const LISTED: [u8; 32] = [2; 32];
/// The key of a peer the server adds but the roster does not list (node 5).
const UNLISTED: [u8; 32] = [5; 32];

/// The fixture configuration at `version` with the listed peer (node 4) and the unlisted one
/// (node 5).
fn two_peers(version: u64) -> Config {
    let mut config = config();
    config.version = version;
    let mut unlisted: PeerPolicy = config.peers[&NodeId(4)].clone();
    unlisted.peer.key = PublicKey(UNLISTED);
    unlisted.peer.addresses = Addresses {
        ipv4: Ipv4Addr::new(10, 254, 0, 5),
        ipv6: "fd01::5".parse().expect("peer IPv6"),
    };
    unlisted.peer.endpoint = Some("192.0.2.5:51820".parse().expect("endpoint"));
    config.peers.insert(NodeId(5), unlisted);
    config
}

/// A gate whose admitted keys the test can change, as a roster publication would.
fn gate(keys: &[[u8; 32]]) -> (PeerGate, Arc<Mutex<Vec<[u8; 32]>>>) {
    let admitted = Arc::new(Mutex::new(keys.to_vec()));
    let shared = Arc::clone(&admitted);
    let gate = PeerGate::new(move |key| shared.lock().expect("gate keys").contains(key));
    (gate, admitted)
}

/// The node IDs of the peers in `config`.
fn peers(config: &Config) -> Vec<NodeId> {
    config.peers.keys().copied().collect()
}

/// The node IDs of the peers saved in the public state at `path`.
fn saved_peers(path: &Path) -> Vec<NodeId> {
    peers(
        read_public_state(path)
            .expect("read saved state")
            .expect("saved state")
            .config
            .as_ref()
            .expect("saved config"),
    )
}

/// What the recording worker was asked to apply, in order.
type Applied = Arc<Mutex<Vec<Config>>>;

/// An up node on a recording worker, holding an accepted version 11 with no peers and saving to
/// its own folder. Returns the node, its saved-state path and what the worker applied.
fn up_node(directory: &Path) -> (Node, std::path::PathBuf, Applied) {
    let mut accepted = config();
    accepted.version = 11;
    accepted.peers.clear();
    let state_path = directory.join(PUBLIC_STATE);
    let store = crate::node_state::Store::open_for_macos(directory).expect("open Mac store");
    write_public_state(
        &state_path,
        &SavedState {
            enabled: true,
            config: Some(accepted.clone()),
            routes: route_addresses(&accepted),
            interface: Some("utun-test".to_owned()),
            port: 51820,
            ..SavedState::default()
        },
    )
    .expect("save the accepted state");
    let identity = Identity {
        public_key: accepted.local_key.expect("bound key"),
        port: 51820,
        compact_access: true,
        #[cfg(feature = "mesh-dns")]
        dns_names: false,
        key_rotation: false,
        authority_epoch: true,
        rotation_continuity: true,
    };
    let applied = Arc::new(Mutex::new(Vec::new()));
    let node = Node::from_test_state(crate::macos_node::NodeState {
        enabled: true,
        worker: Some(recording_worker(Arc::clone(&applied))),
        store: Some(store),
        identity: Some(identity),
        config: Some(accepted.clone()),
        authority_reset_pending: false,
        pending: None,
        routes: route_addresses(&accepted),
        interface: Some("utun-test".to_owned()),
        port: 51820,
        path: Some(state_path.clone()),
        binding: None,
        network_status: crate::macos_node::subnet::NetworkStatus::default(),
    });
    (node, state_path, applied)
}

/// Send `config` to `node` as one complete snapshot; return whether it was applied.
fn send(node: &mut Node, config: &Config) -> bool {
    let mut applied = false;
    for chunk in chunks_with_epoch(None, config, AUTHORITY_EPOCH_A) {
        applied = node.chunk(chunk).expect("snapshot accepted");
    }
    applied
}

/// A server sends a listed and an unlisted peer: the Mac installs, saves and hands its tunnel
/// only the listed one.
#[test]
fn a_mac_installs_a_listed_peer_and_refuses_an_unlisted_one() {
    let directory = test_directory();
    let (mut node, state_path, applied) = up_node(&directory.0);
    node.set_peer_gate(gate(&[LISTED]).0);

    assert!(send(&mut node, &two_peers(12)));

    assert_eq!(peers(node.config().expect("accepted")), [NodeId(4)]);
    let applied = applied.lock().expect("applied configs");
    assert_eq!(peers(applied.last().expect("one apply")), [NodeId(4)]);
    assert_eq!(saved_peers(&state_path), [NodeId(4)]);
}

/// A gate that refuses every key (a re-joining host, or one whose roster could not be verified)
/// leaves the Mac with no peer: none reaches the tunnel, the listed one included. An unanchored
/// host gets the same refusal once hosts can anchor through the join link (#801 L1); until
/// then its gate admits every key (#994, D532).
#[test]
fn a_gate_that_admits_nothing_installs_no_peer() {
    let directory = test_directory();
    let (mut node, state_path, applied) = up_node(&directory.0);
    node.set_peer_gate(PeerGate::new(|_| false));

    assert!(send(&mut node, &two_peers(12)));

    assert!(node.config().expect("accepted").peers.is_empty());
    let applied = applied.lock().expect("applied configs");
    assert!(applied.last().expect("one apply").peers.is_empty());
    assert!(saved_peers(&state_path).is_empty());
}

/// Without a gate the node keeps the server's peers as before: the control for the two tests
/// above, so they fail if the gate stops being consulted rather than if the fixture changes.
#[test]
fn a_node_without_a_gate_keeps_every_peer() {
    let directory = test_directory();
    let (mut node, _, _) = up_node(&directory.0);

    assert!(send(&mut node, &two_peers(12)));

    assert_eq!(
        peers(node.config().expect("accepted")),
        [NodeId(4), NodeId(5)]
    );
}

/// A roster change that drops a host removes its installed peer at once, at the same
/// revision, without waiting for the server's next snapshot; nothing is applied when every
/// installed peer is still listed.
#[test]
fn a_roster_change_removes_an_installed_peer() {
    let directory = test_directory();
    let (mut node, state_path, applied) = up_node(&directory.0);
    let (gate, admitted) = gate(&[LISTED, UNLISTED]);
    node.set_peer_gate(gate);
    assert!(send(&mut node, &two_peers(12)));
    assert_eq!(
        peers(node.config().expect("accepted")),
        [NodeId(4), NodeId(5)]
    );
    let before = applied.lock().expect("applied configs").len();

    node.reconcile_roster_peers().expect("nothing to drop");
    assert_eq!(applied.lock().expect("applied configs").len(), before);

    admitted
        .lock()
        .expect("gate keys")
        .retain(|key| key == &LISTED);
    node.reconcile_roster_peers().expect("narrowed");

    let installed = node.config().expect("accepted");
    assert_eq!(peers(installed), [NodeId(4)]);
    assert_eq!(installed.version, 12, "narrowed at the same revision");
    let applied = applied.lock().expect("applied configs");
    assert_eq!(applied.len(), before + 1);
    assert_eq!(peers(applied.last().expect("narrowed apply")), [NodeId(4)]);
    assert_eq!(saved_peers(&state_path), [NodeId(4)]);
}

/// A restart never brings an unlisted peer back from disk: restoring through the gate keeps
/// only listed peers, while a restore without a gate (the control) keeps both.
#[test]
fn a_restore_through_the_gate_drops_saved_unlisted_peers() {
    let directory = test_directory();
    // Saved like a stopped node: a restore that finds peer routes refuses state with no
    // interface, so the state names a (never opened) utun. Each restore rewrites the state, so
    // it is saved again before each one.
    let save = || {
        let saved = two_peers(12);
        write_public_state(
            &directory.join(PUBLIC_STATE),
            &SavedState {
                enabled: false,
                routes: route_addresses(&saved),
                config: Some(saved),
                interface: Some("utun99999".to_owned()),
                port: 0,
                ..SavedState::default()
            },
        )
        .expect("save two peers");
    };

    save();
    let ungated = Node::restore(&directory.0, None).expect("restore without a gate");
    assert_eq!(
        peers(ungated.config().expect("restored")),
        [NodeId(4), NodeId(5)]
    );
    drop(ungated);

    save();
    let gated = Node::restore_with_peer_gate(&directory.0, None, gate(&[LISTED]).0)
        .expect("restore through the gate");
    assert_eq!(peers(gated.config().expect("restored")), [NodeId(4)]);
}
