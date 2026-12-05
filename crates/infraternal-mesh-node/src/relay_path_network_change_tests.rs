//! What a desktop's relay connection does when the host wakes or its network changes.
#![allow(clippy::unwrap_used)]

use super::*;
use infraternal_plugin_relay::{
    relay::{Limits, Relay},
    testing::{Authority, Purpose},
};
use tokio::time::timeout;

/// A change that leaves packets leaving from the same address keeps the connection; a
/// wake replaces it at once, without waiting for it to time out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wake_replaces_the_relay_connection_at_once() {
    let mut authority = Authority::new();
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        authority.issue(Purpose::Relay("relay.example.org")),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let (events, mut received) = mpsc::channel(64);
    let paths = RelayPaths::start(
        PairSecret::from_private(&[21; 32]).unwrap(),
        9,
        vec![RelaySpec {
            lookup_port: None,
            address: Some(relay.local_addr().unwrap()),
            websocket: false,
            name: "relay.example.org".into(),
        }],
        authority.issue(Purpose::Host(HostId([5; 16]))),
        events,
    )
    .unwrap();
    let second = Duration::from_secs(1);
    let next = timeout(second, received.recv()).await.unwrap();
    assert_eq!(next, Some(Event::RelayUp { relay: 0 }));

    paths.network_changed(false);
    let quiet = timeout(Duration::from_millis(300), received.recv()).await;
    assert!(quiet.is_err(), "the same path keeps the relay: {quiet:?}");

    paths.network_changed(true);
    let down = timeout(second, received.recv()).await.unwrap();
    assert_eq!(down, Some(Event::RelayDown { relay: 0 }));
    let up = timeout(second, received.recv()).await.unwrap();
    assert_eq!(up, Some(Event::RelayUp { relay: 0 }));
    paths.shutdown(false).await;
    relay.close().await;
}

/// A wake redials the protected hostname even when its old address still answers QUIC.
#[tokio::test]
async fn j1804_named_udp_reconnect_looks_up_the_new_address() {
    use infraternal_plugin_api::name_lookup::test_names::answer_for;

    let mut authority = Authority::new();
    let name = "relay-j1804-redial.example.org";
    let first = Relay::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        authority.issue(Purpose::Relay(name)),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = SocketAddr::from(([127, 0, 0, 2], first_addr.port()));
    let second = Relay::start(
        second_addr,
        authority.issue(Purpose::Relay(name)),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    answer_for(name, &[first_addr.ip()], Duration::ZERO, Duration::ZERO);
    let specs = resolve_relays(&[RelayEntry {
        name: name.to_owned(),
        port: first_addr.port(),
        addresses: Vec::new(),
        websocket: false,
    }])
    .await;
    let (events, mut received) = mpsc::channel(16);
    let paths = RelayPaths::start(
        PairSecret::from_private(&[22; 32]).unwrap(),
        9,
        specs,
        authority.issue(Purpose::Host(HostId([6; 16]))),
        events,
    )
    .unwrap();
    let limit = Duration::from_secs(5);
    assert_eq!(
        timeout(limit, received.recv()).await.unwrap(),
        Some(Event::RelayUp { relay: 0 })
    );

    answer_for(name, &[second_addr.ip()], Duration::ZERO, Duration::ZERO);
    paths.network_changed(true);
    assert_eq!(
        timeout(limit, received.recv()).await.unwrap(),
        Some(Event::RelayDown { relay: 0 })
    );
    assert_eq!(
        timeout(limit, received.recv()).await.unwrap(),
        Some(Event::RelayUp { relay: 0 })
    );
    assert_eq!(
        read(&paths.shared.live[0])
            .as_ref()
            .and_then(|live| live.client.remote_address()),
        Some(second_addr),
        "the new DNS answer must receive the authenticated reconnect"
    );
    paths.shutdown(false).await;
    first.close().await;
    second.close().await;
}

/// The source address of a connected socket is the one packets leave from; nothing is
/// sent to find it.
#[test]
fn the_source_toward_this_host_is_loopback() {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    assert_eq!(source_toward(target), Some(Ipv4Addr::LOCALHOST.into()));
}
