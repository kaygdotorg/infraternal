//! Converts GotaTun peer snapshots into mesh counters and confirmed paths.

use crate::{dataplane::Config, policy::model::PublicKey};
#[cfg(all(unix, feature = "engine"))]
use gotatun::device::configure::PeerStats;
use serde::{Deserialize, Serialize};
#[cfg(all(unix, feature = "engine"))]
use std::net::SocketAddr;
use std::{
    collections::BTreeMap,
    // Needed without the engine too: `Counters` are part of every build.
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Peer statistics use the same public shape as the Linux kernel adapter.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Counters {
    /// Configured keepalive interval in seconds, or zero when disabled.
    #[serde(default)]
    pub persistent_keepalive_secs: u16,
    /// Last handshake time as Unix seconds, or zero before the first handshake.
    pub handshake_secs: u64,
    /// Subsecond part of the handshake time used by relay decisions.
    #[cfg(feature = "relay")]
    #[serde(skip)]
    pub handshake_nanos: u32,
    /// Bytes received from this peer.
    pub received_bytes: u64,
    /// Bytes sent to this peer.
    pub sent_bytes: u64,
    /// Last endpoint reported by the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<std::net::SocketAddr>,
}

impl Counters {
    /// When the last handshake completed, or `None` before the first. A build without the
    /// relay feature knows it to the second.
    #[must_use]
    pub fn handshake_at(&self) -> Option<SystemTime> {
        #[cfg(feature = "relay")]
        let nanos = self.handshake_nanos;
        #[cfg(not(feature = "relay"))]
        let nanos = 0;
        (self.handshake_secs != 0).then(|| UNIX_EPOCH + Duration::new(self.handshake_secs, nanos))
    }
}

/// Peer counters indexed by device key.
pub type CounterMap = BTreeMap<PublicKey, Counters>;

/// Return one authenticated address per active installed key.
#[cfg(all(unix, feature = "engine"))]
#[must_use]
pub fn confirmed_endpoints(peers: Vec<PeerStats>) -> Vec<(PublicKey, SocketAddr)> {
    peers
        .into_iter()
        .filter(|peer| !peer.peer.allowed_ips.is_empty())
        .filter_map(|peer| {
            let key = PublicKey(*peer.peer.public_key.as_bytes());
            peer.stats
                .confirmed_endpoint
                .map(|endpoint| (key, endpoint))
        })
        .collect()
}

/// Convert the engine's relative handshake times and byte counts to public counters.
#[cfg(all(unix, feature = "engine"))]
#[must_use]
pub fn counters(peers: Vec<PeerStats>) -> CounterMap {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut counters = CounterMap::new();
    for peer in peers {
        let age = peer.stats.last_handshake.unwrap_or_default();
        let timestamp = if peer.stats.last_handshake.is_some() {
            now.checked_sub(age).unwrap_or_default()
        } else {
            Duration::ZERO
        };
        let key = crate::policy::model::PublicKey(*peer.peer.public_key.as_bytes());
        counters.insert(
            key,
            Counters {
                persistent_keepalive_secs: peer.peer.keepalive.unwrap_or(0),
                handshake_secs: timestamp.as_secs(),
                #[cfg(feature = "relay")]
                handshake_nanos: timestamp.subsec_nanos(),
                received_bytes: u64::try_from(peer.stats.rx_bytes).unwrap_or(u64::MAX),
                sent_bytes: u64::try_from(peer.stats.tx_bytes).unwrap_or(u64::MAX),
                endpoint: peer.peer.endpoint,
            },
        );
    }
    counters
}

/// One installed peer as a person looking for a missing direct path reads it (#580).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPath {
    /// The coordinator node id used to find this peer's relay path.
    pub node: crate::policy::model::NodeId,
    /// The peer's mesh IPv4 address.
    pub address: std::net::Ipv4Addr,
    /// Where packets are sent now: the address the engine holds, else the configured one.
    /// None means this node waits for the peer to reach it first.
    pub endpoint: Option<std::net::SocketAddr>,
    /// Seconds since the last completed handshake; none before the first one.
    pub handshake_age_secs: Option<u64>,
    /// Bytes received from this peer.
    pub received_bytes: u64,
    /// Bytes sent to this peer.
    pub sent_bytes: u64,
}

/// The paths to every peer this node installs (those its policy lets it reach), in node
/// order. `now_secs` is the wall clock in Unix seconds, the clock handshake times use.
#[must_use]
pub fn peer_paths(config: &Config, counters: &CounterMap, now_secs: u64) -> Vec<PeerPath> {
    config
        .peers
        .iter()
        .filter(|(_, policy)| policy.has_network_access())
        .map(|(&node, policy)| {
            let peer = &policy.peer;
            let seen = counters.get(&peer.key).or_else(|| {
                peer.previous_key
                    .as_ref()
                    .and_then(|previous| counters.get(previous))
            });
            PeerPath {
                node,
                address: peer.addresses.ipv4,
                endpoint: seen.and_then(|seen| seen.endpoint).or(peer.endpoint),
                handshake_age_secs: seen
                    .map(|seen| seen.handshake_secs)
                    .filter(|at| *at != 0)
                    .map(|at| now_secs.saturating_sub(at)),
                received_bytes: seen.map_or(0, |seen| seen.received_bytes),
                sent_bytes: seen.map_or(0, |seen| seen.sent_bytes),
            }
        })
        .collect()
}

/// Peer paths from a policy snapshot and the engine's counters.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod path_tests {
    use super::*;

    /// Only reachable peers are listed; each shows the engine's endpoint over the
    /// configured one, and an age only after a handshake.
    #[test]
    fn paths_list_reachable_peers_with_their_last_handshake() {
        let key = |byte: u8| PublicKey([byte; 32]);
        let peer = |byte: u8, endpoint: Option<&str>, access: &str| {
            serde_json::json!({
                "peer": {
                    "key": key(byte),
                    "addresses": {"ipv4": format!("10.254.0.{byte}"), "ipv6": "fd00::1"},
                    "endpoint": endpoint,
                },
                "inbound": access,
                "outbound": access,
                "access_ssh": null,
                "networks": {},
            })
        };
        let config: Config = serde_json::from_value(serde_json::json!({
            "node": 1,
            "version": 1,
            "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd00::2"},
            "default_policy": "Allow",
            "peers": {
                "2": peer(2, Some("192.0.2.2:10254"), "All"),
                "3": peer(3, None, "All"),
                "4": peer(4, Some("192.0.2.4:10254"), "None"),
            },
        }))
        .unwrap();
        let mut counters = CounterMap::new();
        counters.insert(
            key(2),
            Counters {
                handshake_secs: 1_000,
                received_bytes: 5,
                sent_bytes: 7,
                endpoint: Some("203.0.113.9:4000".parse().unwrap()),
                ..Counters::default()
            },
        );
        assert_eq!(
            peer_paths(&config, &counters, 1_012),
            vec![
                PeerPath {
                    node: crate::policy::model::NodeId(2),
                    address: "10.254.0.2".parse().unwrap(),
                    endpoint: Some("203.0.113.9:4000".parse().unwrap()),
                    handshake_age_secs: Some(12),
                    received_bytes: 5,
                    sent_bytes: 7,
                },
                PeerPath {
                    node: crate::policy::model::NodeId(3),
                    address: "10.254.0.3".parse().unwrap(),
                    endpoint: None,
                    handshake_age_secs: None,
                    received_bytes: 0,
                    sent_bytes: 0,
                },
            ]
        );
    }
}
