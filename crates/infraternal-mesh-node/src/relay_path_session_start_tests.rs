//! Who starts a relayed session, and when.
#![allow(clippy::unwrap_used)]

use super::*;
use infraternal_plugin_relay::{
    relay::{Limits, Relay},
    testing::{Authority, Purpose},
};

/// Records when this end was told to start its session.
#[derive(Clone, Default)]
struct Starts(Arc<Mutex<Vec<Instant>>>, bool);

impl EndpointUpdater for Starts {
    fn starts_from_both_ends(&self) -> bool {
        !self.1
    }

    fn handshake_preparer(
        &self,
        _peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        Ok(Arc::new(|| Ok(())))
    }

    fn handshake_starter(
        &self,
        _peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        let starts = self.0.clone();
        Ok(Arc::new(move || lock(&starts).push(Instant::now())))
    }

    fn route_mtu_updater(&self, _peer: &dataplane::Peer) -> RouteMtuUpdater {
        Arc::new(|_| Ok(()))
    }

    fn restorer(
        &self,
        _peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        Ok(Arc::new(|| Ok(())))
    }
}

/// Both ends of one pair are linked through a relay in this process. Each end's
/// starts are returned, the lower key's first.
async fn linked_pair(kernel: bool) -> (Starts, Starts) {
    let mut authority = Authority::new();
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        authority.issue(Purpose::Relay("relay.example.org")),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let mut keys = [[11_u8; 32], [12_u8; 32]];
    keys.sort_by_key(|key| PairSecret::from_private(key).unwrap().public());
    let mut ends = Vec::new();
    for (own, other, label) in [(keys[0], keys[1], 1_u8), (keys[1], keys[0], 2)] {
        let (events, receiver) = mpsc::channel(64);
        let paths = RelayPaths::start(
            PairSecret::from_private(&own).unwrap(),
            9,
            vec![RelaySpec {
                lookup_port: None,
                address: Some(relay.local_addr().unwrap()),
                websocket: false,
                name: "relay.example.org".into(),
            }],
            authority.issue(Purpose::Host(HostId([label; 16]))),
            events,
        )
        .unwrap();
        let mut starts = Starts(Arc::default(), kernel);
        let peer = dataplane::Peer {
            key: PairSecret::from_private(&other).unwrap().public(),
            previous_key: None,
            previous_active: false,
            addresses: crate::policy::model::Addresses {
                ipv4: "10.254.0.2".parse().unwrap(),
                ipv6: "fd01::2".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        paths
            .relay_with_endpoint(&mut starts, HostId([3 - label; 16]), &peer)
            .await
            .unwrap();
        ends.push((starts, paths, receiver));
    }
    // sleep: both ends link and start; the start has no other signal here.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let starts = (ends[0].0.clone(), ends[1].0.clone());
    for (_, paths, _) in ends {
        paths.shutdown(false).await;
    }
    relay.close().await;
    starts
}

/// A peer that kept an old session never starts a new one, so an end that just
/// restarted must start it whatever the order of the two keys, and at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_ends_start_a_relayed_session_at_once() {
    let (lower, higher) = linked_pair(false).await;
    let (lower, higher) = (lock(&lower.0).clone(), lock(&higher.0).clone());
    assert_eq!((lower.len(), higher.len()), (1, 1), "each end starts once");
    let apart = higher[0]
        .saturating_duration_since(lower[0])
        .max(lower[0].saturating_duration_since(higher[0]));
    assert!(apart < Duration::from_millis(500), "{apart:?}");
}

/// The kernel engine starts a session by resetting the peer, so only the lower key
/// does it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kernel_ends_keep_the_lower_key_rule() {
    let (lower, higher) = linked_pair(true).await;
    assert_eq!((lock(&lower.0).len(), lock(&higher.0).len()), (1, 0));
}
