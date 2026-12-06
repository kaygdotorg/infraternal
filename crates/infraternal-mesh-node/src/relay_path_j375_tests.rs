//! Deterministically exercises a stale relay-MTU write across direct-path fallback (#381).
use super::*;
use infraternal_plugin_relay::{
    relay::{Admission, Limits, Relay},
    testing::{Authority, Purpose},
    tls,
};
use std::sync::atomic::{AtomicBool, AtomicU16};

/// An endpoint adapter that pauses concurrent shim creation before insertion.
struct ConcurrentAddUpdater {
    rendezvous: Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>,
    prepared: Arc<std::sync::atomic::AtomicUsize>,
    restored: Arc<std::sync::atomic::AtomicUsize>,
}

impl ConcurrentAddUpdater {
    /// Create an adapter with a bounded rendezvous and callback counters.
    fn new() -> Self {
        Self {
            rendezvous: Arc::new((std::sync::Mutex::new(0), std::sync::Condvar::new())),
            prepared: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            restored: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

impl EndpointUpdater for ConcurrentAddUpdater {
    fn handshake_preparer(
        &self,
        _peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        self.prepared.fetch_add(1, Ordering::Relaxed);
        let (count, ready) = &*self.rendezvous;
        let mut count = count.lock().unwrap();
        *count += 1;
        ready.notify_all();
        let (count, _) = ready
            .wait_timeout_while(count, Duration::from_millis(100), |count| *count < 2)
            .unwrap();
        drop(count);
        let restored = self.restored.clone();
        Ok(Arc::new(move || {
            restored.fetch_add(1, Ordering::Relaxed);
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
}

/// Build a data-plane peer for relay-path tests without touching a `WireGuard` device.
fn test_peer(key: u8) -> dataplane::Peer {
    dataplane::Peer {
        key: PairSecret::from_private(&[key; 32]).unwrap().public(),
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
    }
}

/// Start idle relay paths for a host identity; an empty relay list sends no network traffic.
fn idle_paths(host: HostId) -> Arc<RelayPaths> {
    let mut authority = Authority::new();
    let credentials = authority.issue(Purpose::Host(host));
    let (events, _receiver) = mpsc::channel(16);
    Arc::new(
        RelayPaths::start(
            PairSecret::from_private(&[1; 32]).unwrap(),
            9,
            Vec::new(),
            credentials,
            events,
        )
        .unwrap(),
    )
}

/// Two judges for one pair share one shim instead of orphaning the first socket and task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_add_peer_reuses_one_loopback_socket() {
    let host = HostId([7; 16]);
    let paths = idle_paths(host);
    let mut peer = test_peer(2);
    peer.endpoint = Some("127.0.0.1:10002".parse().unwrap());
    let mut first_updater = ConcurrentAddUpdater::new();
    let mut second_updater = ConcurrentAddUpdater {
        rendezvous: first_updater.rendezvous.clone(),
        prepared: first_updater.prepared.clone(),
        restored: first_updater.restored.clone(),
    };
    let prepared = first_updater.prepared.clone();
    let first_paths = paths.clone();
    let second_paths = paths.clone();
    let first_peer = peer.clone();
    let second_peer = peer.clone();
    let first = tokio::spawn(async move {
        first_paths
            .relay_with_endpoint(&mut first_updater, host, &first_peer)
            .await
    });
    let second = tokio::spawn(async move {
        second_paths
            .relay_with_endpoint(&mut second_updater, host, &second_peer)
            .await
    });

    let first_socket = first.await.unwrap().unwrap();
    let second_socket = second.await.unwrap().unwrap();
    assert_eq!(first_socket, second_socket);
    // One shim builds one relayed handshake preparer and one shared direct restorer.
    assert_eq!(prepared.load(Ordering::Relaxed), 2);
    assert_eq!(read(&paths.shared.peers).len(), 1);
    assert_eq!(lock(&paths.shims).len(), 1);
    paths.shutdown(false).await;
}

/// Clearing the relay list restores the configured endpoint before closing a loopback shim.
#[tokio::test]
async fn stopping_relay_paths_restores_endpointless_peers() {
    let host = HostId([6; 16]);
    let paths = idle_paths(host);
    let mut updater = ConcurrentAddUpdater::new();
    paths
        .relay_with_endpoint(&mut updater, host, &test_peer(6))
        .await
        .unwrap();
    let restored = updater.restored.clone();

    paths.shutdown(true).await;

    assert_eq!(restored.load(Ordering::Relaxed), 1);
    assert!(read(&paths.shared.peers).is_empty());
    assert!(lock(&paths.shims).is_empty());
}

/// A delayed relay callback must not overwrite a subsequently restored direct MTU.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_relay_callback_must_not_overwrite_direct_path_budget() {
    let mut authority = Authority::new();
    let admission: Admission = Arc::new(|_| true);
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        authority.issue(Purpose::Relay("relay.mesh.test")),
        Limits::default(),
        admission,
    )
    .unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let client_config =
        tls::client_config(authority.issue(Purpose::Host(HostId([1; 16])))).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1472)
        .min_mtu(1472)
        .mtu_discovery_config(None);
    let mut client_config = client_config;
    client_config.transport_config(Arc::new(transport));
    let (client, _notices) = Client::connect(
        &endpoint,
        client_config.clone(),
        relay.local_addr().unwrap(),
        "relay.mesh.test",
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
                name: "relay.mesh.test".into(),
            },
            standby_for: None,
            staged: false,
        },
    ));
    let maximum = live.client.max_datagram_size();
    assert_eq!(maximum, Some(1434));
    let budget = Arc::new(AtomicU16::new(1392));
    let callback_budget = budget.clone();
    let callback: RouteMtuUpdater = Arc::new(move |mtu| {
        callback_budget.store(mtu.unwrap_or(1200), Ordering::Release);
        Ok(())
    });
    let secret = PairSecret::from_private(&[1; 32]).unwrap();
    let host = HostId([2; 16]);
    let engine = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer = Arc::new(Peer {
        host,
        probe_registration: 0,
        key: PairSecret::from_private(&[2; 32]).unwrap().public(),
        both_start: false,
        prepare_handshake: Arc::new(|| Ok(())),
        handshake_starter: Arc::new(|| {}),
        rehandshake: Arc::new(|| {}),
        route_mtu_updater: callback,
        use_direct: Mutex::new(Vec::new()),
        restore: Arc::new(|| Ok(())),
        socket: Arc::new(ShimSocket::bind(engine.local_addr().unwrap().port()).unwrap()),
        ingress: Mutex::default(),
        ingress_revision: AtomicU64::new(0),
        route_mtu_generation: Mutex::new(0),
        state: Mutex::new(PeerState {
            active: Some((0, LinkId(1))),
            ..PeerState::new(1)
        }),
        active: RwLock::new(Some((live.clone(), LinkId(1)))),
        relay_ready: AtomicBool::new(true),
        handing_off: AtomicBool::new(false),
        handoff_probe: None,
        race_direct: Mutex::new(None),
        refreshing_route_mtu: AtomicBool::new(false),
        next_round_ms: AtomicU64::new(0),
        received_us: Box::new([AtomicU64::new(0)]),
        publishing: tokio::sync::Mutex::default(),
        writes: Arc::default(),
        proof: Mutex::default(),
    });
    let (events, _rx) = mpsc::channel(16);
    let shared = Arc::new(Shared {
        local: secret.public(),
        secret,
        wg_port: 0,
        quic: Some(QuicDial {
            endpoint,
            config: Arc::new(move || Ok(client_config.clone())),
        }),
        underlay: None,
        network: watch::channel(NetworkChange::default()).0,
        carry: carry::Budget::new(0),
        fallback: None,
        https_registrations: connection::HttpsRegistrations::default(),
        relays: vec![],
        desired: RwLock::default(),
        list_revision: watch::channel(0).0,
        list_revision_now: AtomicU64::new(0),
        proved_revision: Mutex::new(None),
        proved_relays: RwLock::default(),
        unreachable: std::sync::Mutex::default(),
        proved_generation: AtomicU64::new(0),
        stage_traffic: connection::StageTraffic::default(),
        slot_changed: tokio::sync::Notify::new(),
        usage_changed: tokio::sync::watch::channel(()).0,
        live: vec![],
        peers: RwLock::new(HashMap::from([(host, peer.clone())])),
        events,
        counters: Counters::default(),
        epoch: Instant::now(),
        tokens: AtomicU64::new(1),
        probes: OnceLock::new(),
    });
    let stale_generation = *lock(&peer.route_mtu_generation);
    let delayed_peer = peer.clone();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let delayed_relay_result = tokio::spawn(async move {
        release_rx.await.unwrap();
        update_peer_route_mtu(&delayed_peer, stale_generation, Some(1392)).await
    });
    // This is settle's direct-path order: retire the relay, then restore the direct budget.
    settle(&shared, &peer).await;
    assert!(read(&peer.active).is_none());
    assert_eq!(budget.load(Ordering::Acquire), 1200);
    release_tx.send(()).unwrap();
    assert!(delayed_relay_result.await.unwrap());
    let final_budget = budget.load(Ordering::Acquire);
    let mut tracker = RelayMtuTracker::default();
    assert_eq!(tracker.update(maximum), Some(1392));
    assert_eq!(tracker.update(maximum), None);
    live.client.close();
    relay.close().await;
    println!(
        "direct MTU=1200, stale relay MTU=1392, final route MTU={final_budget}, unchanged relay limit produces no further refresh"
    );
    assert_eq!(
        final_budget, 1200,
        "inactive relay overwrote the direct path's safe route budget"
    );
}
