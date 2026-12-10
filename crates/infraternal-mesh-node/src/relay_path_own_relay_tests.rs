//! The server's own node on its own relay role (#837).
//!
//! The node embedded in the server process has no host leaf, so it reaches the relay role
//! of its own process over an in-memory pipe ([`RelayPaths::start_own_relay`]). These tests
//! prove that a peer with no UDP route to that node still completes a real `WireGuard`
//! handshake with it, and that the pipe registers under the relay's own id.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use gotatun::{
    noise::{Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
    packet::{Packet, WgKind},
    x25519::{PublicKey as X25519PublicKey, StaticSecret},
};
use infraternal_plugin_relay::{
    relay::{Limits, Relay},
    testing::{Authority, Purpose},
    tls,
};
use tokio::net::UdpSocket;

/// The server node's static mesh key.
const SERVER: [u8; 32] = [51; 32];
/// The peer's (a phone's) static mesh key.
const PHONE: [u8; 32] = [52; 32];
/// The relay's name, which both ends bind their pair tokens to.
const NAME: &str = "relay.example.org";

/// Accepts every link and starts nothing: the test drives the handshake itself.
struct Quiet;

impl EndpointUpdater for Quiet {
    fn starts_from_both_ends(&self) -> bool {
        true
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
        Ok(Arc::new(|| {}))
    }

    fn rehandshake(&self, _peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        Ok(Arc::new(|| {}))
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

/// A peer with the key `of`, with no endpoint and no candidates: the only way to it is the
/// relay shim.
fn unreachable_peer(of: [u8; 32], last: u8) -> dataplane::Peer {
    dataplane::Peer {
        key: PairSecret::from_private(&of).unwrap().public(),
        previous_key: None,
        previous_active: false,
        addresses: crate::policy::model::Addresses {
            ipv4: Ipv4Addr::new(10, 254, 0, last),
            ipv6: "fd01::2".parse().unwrap(),
        },
        endpoint: None,
        candidates: Vec::new(),
        ipv4_only: false,
        side_port: false,
    }
}

/// Wait, bounded, until `events` reports an active relay link.
async fn linked(events: &mut mpsc::Receiver<Event>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = events.recv().await {
            if matches!(event, Event::Active { .. }) {
                return;
            }
        }
        panic!("the relay paths stopped before linking");
    })
    .await
    .expect("the pair links through the relay within 5 s");
}

/// Receive one datagram on an engine socket, bounded.
async fn receive(engine: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0_u8; 2048];
    let (length, from) =
        tokio::time::timeout(Duration::from_secs(2), engine.recv_from(&mut buffer))
            .await
            .expect("the packet crosses the relay within 2 s")
            .unwrap();
    (buffer[..length].to_vec(), from)
}

/// Parse a received datagram as a `WireGuard` message.
fn message(bytes: &[u8]) -> WgKind {
    Packet::copy_from(bytes).try_into_wg().unwrap()
}

/// A `WireGuard` handshake state for `own`, talking to `peer`.
fn tunnel(own: [u8; 32], peer: [u8; 32]) -> Tunn {
    let own = StaticSecret::from(own);
    let public = X25519PublicKey::from(&own);
    Tunn::new(
        own,
        X25519PublicKey::from(&StaticSecret::from(peer)),
        None,
        None,
        IndexTable::from_os_rng(),
        Arc::new(RateLimiter::new(&public, 100)),
    )
}

/// The server's node joins its own relay with no leaf and no socket, a phone joins it over
/// QUIC with its host leaf, and the phone, which has no UDP route to the server's node,
/// completes a full `WireGuard` handshake with it through the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_a_udp_route_handshakes_with_the_servers_own_node() {
    let mut authority = Authority::new();
    let relay_leaf = authority.issue(Purpose::Relay(NAME));
    let relay_id = tls::relay_id(relay_leaf.chain[0].as_ref()).expect("a relay leaf names it");
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        relay_leaf,
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();

    // The server's node: an in-memory pipe into the relay role, as `node_relays` builds it.
    let server_engine = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let acceptor = relay.stream_acceptor();
    let carrier = TcpFallback {
        open: Arc::new(move || {
            let acceptor = acceptor.clone();
            Box::pin(async move {
                let (node, role) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move { acceptor.serve_own_node(role, relay_id).await });
                Ok(Box::new(node) as Box<dyn stream::Carrier>)
            })
        }),
        auth: StreamAuth::OwnRelay,
    };
    let (server_events_tx, mut server_events) = mpsc::channel(64);
    let server = RelayPaths::start_own_relay(
        PairSecret::from_private(&SERVER).unwrap(),
        server_engine.local_addr().unwrap().port(),
        NAME.into(),
        carrier,
        server_events_tx,
    );
    let server_shim = server
        .relay_with_endpoint(&mut Quiet, HostId([1; 16]), &unreachable_peer(PHONE, 1))
        .await
        .unwrap();

    // The phone: an enrolled peer on QUIC, which knows the server's node only by its key.
    let phone_engine = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (phone_events_tx, mut phone_events) = mpsc::channel(64);
    let phone = RelayPaths::start(
        PairSecret::from_private(&PHONE).unwrap(),
        phone_engine.local_addr().unwrap().port(),
        vec![RelaySpec {
            lookup_port: None,
            address: Some(relay.local_addr().unwrap()),
            websocket: false,
            name: NAME.into(),
        }],
        authority.issue(Purpose::Host(HostId([2; 16]))),
        phone_events_tx,
    )
    .unwrap();
    let phone_shim = phone
        .relay_with_endpoint(&mut Quiet, HostId([9; 16]), &unreachable_peer(SERVER, 9))
        .await
        .unwrap();

    linked(&mut server_events).await;
    linked(&mut phone_events).await;
    assert_eq!(relay.stats().links, 1, "one pair links the two ends");

    let mut initiator = tunnel(PHONE, SERVER);
    let mut responder = tunnel(SERVER, PHONE);
    let initiation = initiator.format_handshake_initiation(false).unwrap();
    phone_engine
        .send_to(initiation.into_bytes().as_ref(), phone_shim)
        .await
        .unwrap();

    let (initiation, from) = receive(&server_engine).await;
    assert_eq!(
        from, server_shim,
        "the initiation arrives through the relay shim"
    );
    let TunnResult::WriteToNetwork(response) =
        responder.handle_incoming_packet(message(&initiation))
    else {
        panic!("the server's node answers the initiation");
    };
    server_engine
        .send_to(Packet::from(response).into_bytes().as_ref(), server_shim)
        .await
        .unwrap();

    let (response, from) = receive(&phone_engine).await;
    assert_eq!(
        from, phone_shim,
        "the response returns through the relay shim"
    );
    let TunnResult::WriteToNetwork(confirmation) =
        initiator.handle_incoming_packet(message(&response))
    else {
        panic!("the phone completes its side of the handshake");
    };
    phone_engine
        .send_to(Packet::from(confirmation).into_bytes().as_ref(), phone_shim)
        .await
        .unwrap();

    let (confirmation, _) = receive(&server_engine).await;
    assert!(
        matches!(
            responder.handle_incoming_packet(message(&confirmation)),
            TunnResult::WriteToTunnel(packet) if packet.is_empty()
        ),
        "the server's node confirms the session with the phone's first keepalive"
    );

    phone.shutdown(false).await;
    server.shutdown(false).await;
    relay.close().await;
}

/// The own node's pipe opens with the relay protocol's HELLO, and anything else is closed
/// before it can register.
#[tokio::test]
async fn the_own_relay_pipe_refuses_a_wrong_greeting() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let acceptor = infraternal_plugin_relay::relay::StreamAcceptor::in_process(
        Limits::default(),
        Arc::new(|_| true),
    );
    let (mut node, role) = tokio::io::duplex(1024);
    let served = tokio::spawn(async move { acceptor.serve_own_node(role, HostId([4; 16])).await });
    node.write_all(b"IFR1").await.unwrap();
    let mut reply = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), node.read_to_end(&mut reply))
        .await
        .expect("the relay closes the pipe");
    assert!(read.is_ok());
    assert!(reply.is_empty(), "no HELLO answers a wrong greeting");
    served.await.unwrap();
}
