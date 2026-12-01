//! Tests for relayed recovery after a network change (#580, #704, J1487-3, J1487-7):
//! - a surviving QUIC relay that carries again starts fresh handshakes without a notice,
//!   even when earlier notices fired while the link was still down, and across flaps;
//! - a replaced relay connection starts fresh handshakes even over a live session (W1, J1487-3);
//! - an arrival within 1 s of a start is rate-limited and not swallowed (J1487-7);
//! - a TCP relay (`Session::Tcp`) counts arrivals and starts fresh handshakes (J1487-7).
#![allow(clippy::unwrap_used)]

use super::*;
use infraternal_plugin_relay::{
    relay::{Limits, Relay},
    testing::{Authority, Purpose},
};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::net::UdpSocket;

/// Records `handshake_starter` calls separately from fresh `rehandshake` calls.
#[derive(Clone, Default)]
struct Recorder {
    /// Regular link-start calls (which do not rehandshake over a live session).
    starts: Arc<AtomicUsize>,
    /// Fresh handshake calls (which send even over a live session or one in flight).
    rehandshakes: Arc<AtomicUsize>,
}

impl Recorder {
    /// Total regular link-start calls so far.
    fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }

    /// Total fresh rehandshake calls so far.
    fn rehandshakes(&self) -> usize {
        self.rehandshakes.load(Ordering::SeqCst)
    }
}

impl EndpointUpdater for Recorder {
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
        let starts = self.starts.clone();
        Ok(Arc::new(move || {
            starts.fetch_add(1, Ordering::SeqCst);
        }))
    }

    fn rehandshake(&self, _peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        let rehandshakes = self.rehandshakes.clone();
        Ok(Arc::new(move || {
            rehandshakes.fetch_add(1, Ordering::SeqCst);
        }))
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

/// A UDP hop in front of a relay that can stop carrying anything, both ways, as a link
/// that is down while the QUIC relay connection stays open.
struct Hop {
    /// Where the ends send.
    address: SocketAddr,
    /// Whether datagrams are carried.
    carries: Arc<AtomicBool>,
}

impl Hop {
    /// Start a hop forwarding to `relay`; each sender gets its own upstream socket.
    async fn start(relay: SocketAddr) -> Self {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let address = socket.local_addr().unwrap();
        let carries = Arc::new(AtomicBool::new(true));
        let open = carries.clone();
        tokio::spawn(async move {
            let mut upstream = HashMap::new();
            let mut packet = [0_u8; 2048];
            while let Ok((length, from)) = socket.recv_from(&mut packet).await {
                let toward = if let Some(toward) = upstream.get(&from) {
                    Arc::clone(toward)
                } else {
                    let toward = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                    toward.connect(relay).await.unwrap();
                    let toward = Arc::new(toward);
                    upstream.insert(from, toward.clone());
                    let (back, replies, open) = (socket.clone(), toward.clone(), open.clone());
                    tokio::spawn(async move {
                        let mut packet = [0_u8; 2048];
                        while let Ok(length) = replies.recv(&mut packet).await {
                            if open.load(Ordering::SeqCst) {
                                let _ = back.send_to(&packet[..length], from).await;
                            }
                        }
                    });
                    toward
                };
                if open.load(Ordering::SeqCst) {
                    let _ = toward.send(&packet[..length]).await;
                }
            }
        });
        Self { address, carries }
    }

    /// Carry datagrams from now on, or drop everything in both directions.
    fn carry(&self, carries: bool) {
        self.carries.store(carries, Ordering::SeqCst);
    }
}

/// One end of a relayed pair with a real engine UDP socket standing in for the engine.
struct End {
    paths: RelayPaths,
    events: mpsc::Receiver<Event>,
    recorder: Recorder,
    engine: UdpSocket,
    shim: SocketAddr,
}

/// Two relayed ends connected to a real `Relay`, optionally behind a [`Hop`].
struct RelayedPair {
    ends: Vec<End>,
    relay: Relay,
    hop: Option<Hop>,
}

/// A synthetic WireGuard-shaped data packet (type 4, 64 bytes) for streaming through shims.
fn sample_packet() -> [u8; 64] {
    let mut packet = [0_u8; 64];
    packet[0] = 4;
    packet
}

impl RelayedPair {
    /// Start a QUIC relay and two relayed ends, optionally behind a [`Hop`].
    async fn start_quic(hopped: bool) -> Self {
        let mut authority = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            authority.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let hop = if hopped {
            Some(Hop::start(relay.local_addr().unwrap()).await)
        } else {
            None
        };
        let reached = hop
            .as_ref()
            .map_or_else(|| relay.local_addr().unwrap(), |hop| hop.address);
        let secrets = [[31_u8; 32], [32_u8; 32]];
        let mut ends = Vec::new();
        for index in 0..2 {
            let engine = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let wg_port = engine.local_addr().unwrap().port();
            let (events_tx, events) = mpsc::channel(64);
            let label = u8::try_from(index + 1).unwrap();
            let paths = RelayPaths::start(
                PairSecret::from_private(&secrets[index]).unwrap(),
                wg_port,
                vec![RelaySpec {
                    address: Some(reached),
                    websocket: false,
                    name: "relay.example.org".into(),
                }],
                authority.issue(Purpose::Host(HostId([label; 16]))),
                events_tx,
            )
            .unwrap();
            let mut recorder = Recorder::default();
            let peer = dataplane::Peer {
                key: PairSecret::from_private(&secrets[1 - index])
                    .unwrap()
                    .public(),
                previous_key: None,
                previous_active: false,
                addresses: crate::policy::model::Addresses {
                    ipv4: Ipv4Addr::new(10, 254, 0, label),
                    ipv6: "fd01::2".parse().unwrap(),
                },
                endpoint: None,
                candidates: Vec::new(),
                ipv4_only: false,
                side_port: false,
            };
            let shim = paths
                .relay_with_endpoint(&mut recorder, HostId([3 - label; 16]), &peer)
                .await
                .unwrap();
            ends.push(End {
                paths,
                events,
                recorder,
                engine,
                shim,
            });
        }
        let mut pair = Self { ends, relay, hop };
        pair.wait_linked(Duration::from_secs(5)).await;
        pair
    }

    /// Wait until both ends report an active relay link.
    async fn wait_linked(&mut self, limit: Duration) {
        let deadline = Instant::now() + limit;
        let mut active = [false, false];
        while Instant::now() < deadline && !active.iter().all(|linked| *linked) {
            for (index, end) in self.ends.iter_mut().enumerate() {
                while let Ok(event) = end.events.try_recv() {
                    if let Event::Active { relay: Some(_), .. } = event {
                        active[index] = true;
                    }
                }
            }
            // sleep: poll relay link events until both ends link.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(active.iter().all(|linked| *linked), "both ends must link");
    }

    /// Send data packets from both ends every 25 ms until `stop` returns true or `for_at_most`
    /// elapses, draining any packets echoed back to the engine sockets.
    async fn stream(&mut self, for_at_most: Duration, mut stop: impl FnMut(&[End]) -> bool) {
        let deadline = Instant::now() + for_at_most;
        let packet = sample_packet();
        let mut incoming = [0_u8; 256];
        while Instant::now() < deadline && !stop(&self.ends) {
            for end in &mut self.ends {
                let _ = end.engine.send_to(&packet, end.shim).await;
                while end.engine.try_recv(&mut incoming).is_ok() {}
                while end.events.try_recv().is_ok() {}
            }
            // sleep: pace synthetic traffic while waiting for relay recovery.
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Snapshot each end's fresh `rehandshake` count.
    fn rehandshakes(&self) -> Vec<usize> {
        self.ends
            .iter()
            .map(|end| end.recorder.rehandshakes())
            .collect()
    }

    /// Notify both ends of a network change.
    fn notice(&self, woke: bool) {
        for end in &self.ends {
            end.paths.network_changed(woke);
        }
    }

    /// Shut down both ends and the relay.
    async fn close(self) {
        for end in self.ends {
            end.paths.shutdown(false).await;
        }
        self.relay.close().await;
    }
}

/// A relayed pair whose hop stops carrying and carries again; `notices` runs while it is
/// still down, as the notices of a link coming back before the relay carries.
async fn handshakes_follow_each_reopening(flaps: u32, notices: &[Duration]) {
    let mut pair = RelayedPair::start_quic(true).await;
    pair.stream(Duration::from_millis(400), |_| false).await;
    for flap in 1..=flaps {
        pair.hop.as_ref().unwrap().carry(false);
        pair.notice(false);
        pair.stream(Duration::from_millis(1_500), |_| false).await;
        for (index, after) in notices.iter().enumerate() {
            if index > 0 {
                pair.stream(*after, |_| false).await;
            }
            pair.notice(false);
        }
        pair.stream(Duration::from_millis(300), |_| false).await;
        let before = pair.rehandshakes();

        pair.hop.as_ref().unwrap().carry(true);

        let started = Instant::now();
        let asked = |ends: &[End]| {
            ends.iter()
                .zip(&before)
                .all(|(end, before)| end.recorder.rehandshakes() > *before)
        };
        pair.stream(Duration::from_secs(8), asked).await;
        assert!(
            asked(&pair.ends),
            "flap {flap}: no fresh handshake once the relay carried again, {:?} vs {before:?} after {:?}",
            pair.rehandshakes(),
            started.elapsed()
        );
    }
    pair.close().await;
}

/// The question sent as the link returns is lost, and no notice follows: the relay
/// carrying again starts the fresh handshake (#704).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_carries_again_starts_the_handshake_without_a_notice() {
    handshakes_follow_each_reopening(1, &[]).await;
}

/// Notices come while the relay does not carry yet, the later one 134 ms after the
/// first, as in the outage run that took 2.5 s: the fresh handshake still follows the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notices_before_the_relay_carries_do_not_use_up_the_handshake() {
    let between = [Duration::ZERO, Duration::from_millis(134)];
    handshakes_follow_each_reopening(1, &between).await;
}

/// A relay link that flaps twice starts a fresh handshake each time it carries again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_return_of_a_flapping_relay_link_starts_a_handshake() {
    handshakes_follow_each_reopening(2, &[Duration::ZERO]).await;
}

/// When a wake replaces the relay connection, the new link formed within 30 s must send
/// a fresh `rehandshake` rather than only calling the link starter (which sends nothing
/// over a live session) (J1487-3, W1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_relay_connection_starts_a_fresh_handshake_over_a_live_session() {
    let mut pair = RelayedPair::start_quic(false).await;
    pair.stream(Duration::from_millis(300), |_| false).await;
    let before_rehandshakes = pair.rehandshakes();
    let before_starts: Vec<usize> = pair.ends.iter().map(|end| end.recorder.starts()).collect();

    pair.notice(true);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut rehandshook = false;
    while Instant::now() < deadline {
        if pair
            .ends
            .iter()
            .zip(&before_rehandshakes)
            .all(|(end, before)| end.recorder.rehandshakes() > *before)
        {
            rehandshook = true;
            break;
        }
        // sleep: wait for the replaced connection to reconnect and re-link.
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        rehandshook,
        "replaced relay connection must send fresh rehandshakes: before={before_rehandshakes:?}, after={:?}, starts={before_starts:?}->{:?}",
        pair.rehandshakes(),
        pair.ends
            .iter()
            .map(|end| end.recorder.starts())
            .collect::<Vec<_>>()
    );
    pair.close().await;
}

/// An arrival within 1 s of a previous start is rate-limited until `EVERY` elapses, and
/// must not be swallowed: once the 1 s cooldown passes, it still triggers the start even
/// with no further packets arriving (J1487-7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_arrival_within_one_second_of_a_start_waits_then_starts() {
    let mut pair = RelayedPair::start_quic(false).await;
    let packet = sample_packet();

    // First change + arrival -> immediate start on both ends.
    let before_first = pair.rehandshakes();
    pair.notice(false);
    pair.stream(Duration::from_secs(2), |ends| {
        ends.iter()
            .zip(&before_first)
            .all(|(end, before)| end.recorder.rehandshakes() > *before)
    })
    .await;
    let after_first = pair.rehandshakes();
    assert!(
        after_first
            .iter()
            .zip(&before_first)
            .all(|(after, before)| after > before),
        "first change must trigger a start"
    );

    // Second change immediately after (< 1 s) with ONE burst of packets, then total silence.
    pair.notice(false);
    for end in &pair.ends {
        let _ = end.engine.send_to(&packet, end.shim).await;
    }
    // sleep: within the 1 s rate-limit window, no second start may fire yet.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        pair.rehandshakes(),
        after_first,
        "rate limit must prevent a second start within 1 s"
    );

    // Wait past the 1 s cooldown WITHOUT sending any more packets: the earlier arrival
    // must not have been swallowed.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if pair
            .ends
            .iter()
            .zip(&after_first)
            .all(|(end, before)| end.recorder.rehandshakes() > *before)
        {
            break;
        }
        // sleep: poll until the 1 s cooldown expires and the pending arrival fires.
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        pair.ends
            .iter()
            .zip(&after_first)
            .all(|(end, before)| end.recorder.rehandshakes() > *before),
        "arrival during the 1 s cooldown must fire once the cooldown expires: {after_first:?} -> {:?}",
        pair.rehandshakes()
    );
    pair.close().await;
}

/// A TCP relay (`Session::Tcp`) counts incoming datagrams and notices on `Live::arrived`,
/// so carrying again after a network change starts fresh handshakes there too (J1487-7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tcp_relay_that_carries_again_starts_the_handshake() {
    let authority = Arc::new(Mutex::new(Authority::new()));
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        lock(&authority).issue(Purpose::Relay("relay.example.org")),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let acceptor = relay.stream_acceptor();
    let secrets = [[41_u8; 32], [42_u8; 32]];
    let mut ends = Vec::new();
    let mut underlay_txs = Vec::new();

    for index in 0..2 {
        let engine = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wg_port = engine.local_addr().unwrap().port();
        let (events_tx, events) = mpsc::channel(64);
        let (underlay_tx, underlay_rx) = watch::channel(true);
        underlay_txs.push(underlay_tx);
        let label = u8::try_from(index + 1).unwrap();
        let authority = authority.clone();
        let acceptor = acceptor.clone();
        let carrier = TcpFallback {
            open: Arc::new(move || {
                let acceptor = acceptor.clone();
                Box::pin(async move {
                    let (client_half, server_half) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        acceptor
                            .serve(server_half, Ipv4Addr::LOCALHOST.into())
                            .await;
                    });
                    Ok(Box::new(client_half) as Box<dyn stream::Carrier>)
                })
            }),
            credentials: Arc::new(move || {
                lock(&authority)
                    .issue(Purpose::Host(HostId([label; 16])))
                    .try_into()
            }),
        };
        let paths = RelayPaths::start_stream(
            PairSecret::from_private(&secrets[index]).unwrap(),
            wg_port,
            "relay.example.org".into(),
            carrier,
            events_tx,
            underlay_rx,
        );
        let mut recorder = Recorder::default();
        let peer = dataplane::Peer {
            key: PairSecret::from_private(&secrets[1 - index])
                .unwrap()
                .public(),
            previous_key: None,
            previous_active: false,
            addresses: crate::policy::model::Addresses {
                ipv4: Ipv4Addr::new(10, 254, 0, label),
                ipv6: "fd01::2".parse().unwrap(),
            },
            endpoint: None,
            candidates: Vec::new(),
            ipv4_only: false,
            side_port: false,
        };
        let shim = paths
            .relay_with_endpoint(&mut recorder, HostId([3 - label; 16]), &peer)
            .await
            .unwrap();
        ends.push(End {
            paths,
            events,
            recorder,
            engine,
            shim,
        });
    }

    let mut pair = RelayedPair {
        ends,
        relay,
        hop: None,
    };
    pair.wait_linked(Duration::from_secs(5)).await;
    // sleep: let initial link-start settle before testing carry-again.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = pair.rehandshakes();

    // Report a network change on the surviving TCP relay, then send traffic across it.
    pair.notice(false);
    pair.stream(Duration::from_secs(3), |ends| {
        ends.iter()
            .zip(&before)
            .all(|(end, before)| end.recorder.rehandshakes() > *before)
    })
    .await;
    assert!(
        pair.ends
            .iter()
            .zip(&before)
            .all(|(end, before)| end.recorder.rehandshakes() > *before),
        "TCP relay arrival after a network change must start fresh handshakes: {before:?} -> {:?}",
        pair.rehandshakes()
    );
    drop(underlay_txs);
    pair.close().await;
}
