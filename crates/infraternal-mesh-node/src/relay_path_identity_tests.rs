//! Verify relay rejoin, credential refresh and endpoint cleanup.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use infraternal_plugin_relay::{
    relay::{Admission, Limits, Relay},
    testing::{Authority, Purpose},
    tls,
};

/// A backup's later unlink must leave preference with the original peer link.
#[test]
fn peer_restart_prefers_the_previous_carrier_when_its_link_returns() {
    let mut state = PeerState::new(2);
    state.active = Some((0, LinkId(1)));
    state.links[0] = Some(LinkId(1));
    state.note_peer_unlinked(0);
    state.links[0] = None;
    state.active = Some((1, LinkId(2)));
    state.links[1] = Some(LinkId(2));
    assert_eq!(state.resumed_link(), None);

    state.note_peer_unlinked(1);
    state.links[0] = Some(LinkId(3));
    assert_eq!(state.resumed_link(), Some((0, LinkId(3))));
    assert_eq!(state.resumed_link(), None);
}

/// A candidate that is still under trial cannot become the preferred restart carrier.
#[test]
fn candidate_unlink_does_not_displace_the_proved_carrier() {
    let mut state = PeerState::new(2);
    state.handoff_from = Some(0);
    state.active = Some((1, LinkId(2)));
    state.links[1] = Some(LinkId(2));
    state.note_peer_unlinked(1);
    assert_eq!(state.resumed_link(), None);
}

/// A reconnect after the relay closes asks the credential source for another client config.
#[tokio::test]
async fn relay_reconnect_reads_fresh_client_configuration() {
    let mut authority = Authority::new();
    let config = tls::client_config(authority.issue(Purpose::Host(HostId([4; 16])))).unwrap();
    let admission: Admission = Arc::new(|_| true);
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        authority.issue(Purpose::Relay("relay.example.org")),
        Limits::default(),
        admission,
    )
    .unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let source_calls = calls.clone();
    let source = move || {
        source_calls.fetch_add(1, Ordering::Relaxed);
        Ok(config.clone())
    };
    let (events, _receiver) = mpsc::channel(16);
    let paths = RelayPaths::start_with_config_source(
        PairSecret::from_private(&[5; 32]).unwrap(),
        9,
        vec![RelaySpec {
            lookup_port: None,
            address: Some(relay.local_addr().unwrap()),
            websocket: false,
            name: "relay.example.org".into(),
        }],
        source,
        events,
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while relay.stats().hosts != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the initial relay connection completes");
    relay.close().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while calls.load(Ordering::Relaxed) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("drive asks for fresh credentials before its reconnect");
    paths.shutdown(false).await;
}

/// Returning to the direct path invokes `EndpointUpdater::restorer` rather than
/// `handshake_preparer`, and `release` clears `peer.active` so a pending settle task
/// cannot fire `handshake_starter` against a closed shim.
#[tokio::test]
async fn use_direct_uses_restorer_and_release_clears_active() {
    /// Count the two engine actions so the test can distinguish the chosen path.
    struct CountingUpdater {
        preparer_calls: Arc<std::sync::atomic::AtomicUsize>,
        restorer_calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl EndpointUpdater for CountingUpdater {
        fn handshake_preparer(
            &self,
            _peer: &dataplane::Peer,
        ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
            let calls = self.preparer_calls.clone();
            Ok(Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        }
        fn handshake_starter(
            &self,
            _peer: &dataplane::Peer,
        ) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
            Ok(Arc::new(|| {}))
        }
        fn route_mtu_updater(&self, _peer: &dataplane::Peer) -> RouteMtuUpdater {
            Arc::new(|_| Ok(()))
        }
        fn restorer(
            &self,
            _peer: &dataplane::Peer,
        ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
            let calls = self.restorer_calls.clone();
            Ok(Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        }
    }

    let mut authority = Authority::new();
    let host = HostId([9; 16]);
    let credentials = authority.issue(Purpose::Host(host));
    let (events, _receiver) = mpsc::channel(16);
    let paths = RelayPaths::start(
        PairSecret::from_private(&[9; 32]).unwrap(),
        9,
        Vec::new(),
        credentials,
        events,
    )
    .unwrap();
    let preparer_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let restorer_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut updater = CountingUpdater {
        preparer_calls: preparer_calls.clone(),
        restorer_calls: restorer_calls.clone(),
    };
    let peer_cfg = dataplane::Peer {
        key: PairSecret::from_private(&[10; 32]).unwrap().public(),
        previous_key: None,
        previous_active: false,
        addresses: crate::policy::model::Addresses {
            ipv4: "10.254.0.9".parse().unwrap(),
            ipv6: "fd01::9".parse().unwrap(),
        },
        endpoint: Some("198.51.100.9:51820".parse().unwrap()),
        candidates: Vec::new(),
        ipv4_only: false,
        side_port: false,
    };
    let _local = paths
        .relay_with_endpoint(&mut updater, host, &peer_cfg)
        .await
        .unwrap();
    let shim = read(&paths.shared.peers).get(&host).cloned().unwrap();

    // Calling use_direct must invoke restorer, never handshake_preparer.
    let use_direct = lock(&shim.use_direct)
        .first()
        .map(|(_, use_direct)| use_direct.clone())
        .expect("direct endpoint present");
    let _ = use_direct().unwrap();
    assert_eq!(restorer_calls.load(Ordering::SeqCst), 1);
    assert_eq!(preparer_calls.load(Ordering::SeqCst), 0);

    // release() must clear shim.active so an in-flight settle task sees None.
    let mut relay_authority = Authority::new();
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        relay_authority.issue(Purpose::Relay("r.example.org")),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let client_cfg =
        tls::client_config(relay_authority.issue(Purpose::Host(HostId([8; 16])))).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (client, _notices) = infraternal_plugin_relay::client::Client::connect(
        &endpoint,
        client_cfg,
        relay.local_addr().unwrap(),
        "r.example.org",
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let live = Arc::new(Live::new(
        0,
        Session::Quic(Box::new(client)),
        slots::Target {
            spec: RelaySpec {
                lookup_port: None,
                address: Some(relay.local_addr().unwrap()),
                websocket: false,
                name: "r.example.org".into(),
            },
            standby_for: None,
            staged: false,
        },
    ));
    *write(&shim.active) = Some((live, infraternal_plugin_relay::wire::LinkId(1)));
    paths.release(host).await;
    assert!(
        read(&shim.active).is_none(),
        "release must clear peer.active"
    );
    endpoint.close(0u32.into(), b"done");
    relay.close().await;
    paths.shutdown(false).await;
}
