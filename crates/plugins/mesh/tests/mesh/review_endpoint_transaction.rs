//! Verifies that a refused endpoint-only transaction preserves the endpoint the `GotaTun` device has installed [166], #129.
#![cfg(all(feature = "agent", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_mesh::{
    configuration,
    dataplane::{Config, DefaultPolicy, Peer, PeerPolicy},
    node::Node,
    policy::{
        model::{Addresses, NodeId, PublicKey},
        rules::TrafficPolicy,
    },
    wireguard::{Device, Key},
};
use std::{collections::BTreeMap, fs, net::SocketAddr, os::unix::fs::PermissionsExt};

/// The endpoint the running `GotaTun` device holds for `key`.
fn endpoint(node: &Node, key: PublicKey) -> SocketAddr {
    node.counters()
        .unwrap()
        .get(&key)
        .and_then(|counters| counters.endpoint)
        .expect("public peer endpoint absent")
}

/// Keeps the installed device endpoint when persisting its replacement is refused.
#[test]
#[ignore = "Run inside a dedicated user/network namespace with CAP_NET_ADMIN."]
fn refused_endpoint_persistence_preserves_installed_endpoint() {
    let target = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap());
    let directory = target.join(format!("review-endpoint-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let mut node = Node::restore(&directory).unwrap();
    node.up().unwrap();
    let (_, key) = Key::generate().unwrap();
    let initial: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let mut config = Config {
        authority_epoch: None,
        rotation_operation: None,
        local_key: None,
        server: None,
        node: NodeId(1),
        #[cfg(feature = "mesh-dns")]
        name: None,
        #[cfg(feature = "mesh-dns")]
        dns_suffix: "internal".to_owned(),
        version: 1,
        addresses: Addresses {
            ipv4: "10.254.0.1".parse().unwrap(),
            ipv6: "fd01::1".parse().unwrap(),
        },
        default_policy: DefaultPolicy::Deny,
        exposure: None,
        peers: BTreeMap::from([(
            NodeId(2),
            PeerPolicy {
                peer: Peer {
                    key,
                    previous_key: None,
                    previous_active: false,
                    addresses: Addresses {
                        ipv4: "10.254.0.2".parse().unwrap(),
                        ipv6: "fd01::2".parse().unwrap(),
                    },
                    endpoint: Some(initial),
                    candidates: Vec::new(),
                    ipv4_only: false,
                    side_port: false,
                },
                // `GotaTun` installs only peers with network access.
                inbound: TrafficPolicy::All,
                outbound: TrafficPolicy::All,
                access_ssh: None,
                networks: infraternal_plugin_mesh::dataplane::PeerNetworks::default(),
            },
        )]),
        #[cfg(feature = "mesh-dns")]
        peer_names: std::collections::BTreeMap::new(),
    };
    for chunk in configuration::chunks(None, &config).unwrap() {
        node.chunk(chunk).unwrap();
    }
    assert_eq!(endpoint(&node, key), initial);
    let old = config.clone();
    config.version = 2;
    config.peers.get_mut(&NodeId(2)).unwrap().peer.endpoint =
        Some("192.0.2.2:51820".parse().unwrap());
    // A preexisting temporary file is a supported refusal boundary in Store::save.
    // It contains public fixture text only and must not be overwritten.
    let collision = directory.join(format!("mesh-public.{}.new", std::process::id()));
    fs::write(&collision, b"reserved fixture").unwrap();
    let chunks = configuration::chunks(Some(&old), &config).unwrap();
    assert_eq!(chunks.len(), 1);
    assert!(node.chunk(chunks.into_iter().next().unwrap()).is_err());
    assert_eq!(node.config().unwrap().version, 1);
    let installed = endpoint(&node, key);
    fs::remove_file(collision).unwrap();
    node.down().unwrap();
    assert!(!Device::owned_tun().unwrap());
    fs::remove_dir_all(directory).unwrap();
    assert_eq!(
        installed, initial,
        "refused endpoint update changed the installed endpoint"
    );
}
