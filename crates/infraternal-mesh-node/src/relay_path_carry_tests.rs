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
    /// Whether datagrams are carried, and how many went back toward the ends.
    gate: Arc<Mutex<HopGate>>,
    /// The socket the ends reach, which also sends late datagrams back to them.
    socket: Arc<UdpSocket>,
}

/// The hop's switch and its count of datagrams carried back toward the ends.
///
/// Both forwarding tasks check the switch and send under this lock, so once
/// [`Hop::cut`] returns nothing more leaves the hop and its count is final (#1088).
struct HopGate {
    /// Whether datagrams are carried.
    carries: bool,
    /// Datagrams the hop has handed to the ends' sockets so far.
    delivered: u64,
    /// The last datagram carried back to each end, for [`Hop::cut_late`].
    last: HashMap<SocketAddr, Vec<u8>>,
}

impl Hop {
    /// Start a hop forwarding to `relay`; each sender gets its own upstream socket.
    async fn start(relay: SocketAddr) -> Self {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let address = socket.local_addr().unwrap();
        let gate = Arc::new(Mutex::new(HopGate {
            carries: true,
            delivered: 0,
            last: HashMap::new(),
        }));
        let (open, ends) = (gate.clone(), socket.clone());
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
                            // A loopback send never waits, and a lost one is a lost datagram.
                            let mut gate = lock(&open);
                            if gate.carries && back.try_send_to(&packet[..length], from).is_ok() {
                                gate.delivered += 1;
                                gate.last.insert(from, packet[..length].to_vec());
                            }
                        }
                    });
                    toward
                };
                let gate = lock(&open);
                if gate.carries {
                    let _ = toward.try_send(&packet[..length]);
                }
                drop(gate);
            }
        });
        Self {
            address,
            gate,
            socket: ends,
        }
    }

    /// Carry datagrams from now on, or drop everything in both directions.
    fn carry(&self, carries: bool) {
        lock(&self.gate).carries = carries;
    }

    /// Stop carrying, and return how many datagrams went toward the ends before the cut.
    fn cut(&self) -> u64 {
        let mut gate = lock(&self.gate);
        gate.carries = false;
        gate.delivered
    }

    /// Stop carrying, but hand each end its last datagram again `late` after the cut,
    /// as one sent before the cut that its socket gives up only later (#1088). The
    /// returned count includes these late datagrams.
    fn cut_late(&self, late: Duration) -> u64 {
        let mut gate = lock(&self.gate);
        gate.carries = false;
        for (to, datagram) in std::mem::take(&mut gate.last) {
            gate.delivered += 1;
            let socket = self.socket.clone();
            tokio::spawn(async move {
                // sleep: the injected delay of a datagram already on its way at the cut.
                tokio::time::sleep(late).await;
                let _ = socket.send_to(&datagram, to).await;
            });
        }
        gate.delivered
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

impl End {
    /// Datagrams this end's relay connection has read, acknowledgements included:
    /// the count the carry watch compares to decide that the relay carries again.
    fn received(&self) -> u64 {
        live(&self.paths.shared, 0).map_or(0, |live| match &live.client {
            Session::Quic(client) => client.connection().stats().udp_rx.datagrams,
            Session::Tcp(_) => live.arrived.load(Ordering::SeqCst),
        })
    }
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
                    lookup_port: None,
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
/// still down, as the notices of a link coming back before the relay carries. With
/// `late`, each cut hands every end one datagram from before it only `late` after.
async fn handshakes_follow_each_reopening(
    flaps: u32,
    notices: &[Duration],
    late: Option<Duration>,
) {
    let mut pair = RelayedPair::start_quic(true).await;
    pair.stream(Duration::from_millis(400), |_| false).await;
    for flap in 1..=flaps {
        // The change must come after the last datagram that left the hop before the
        // cut was read: one read after the notice is an arrival on the watched
        // connection, and starts the handshake while the hop is still down (#1088).
        let hop = pair.hop.as_ref().unwrap();
        let delivered = late.map_or_else(|| hop.cut(), |late| hop.cut_late(late));
        let drained = |ends: &[End]| ends.iter().map(End::received).sum::<u64>() >= delivered;
        pair.stream(Duration::from_secs(5), drained).await;
        assert!(
            drained(&pair.ends),
            "flap {flap}: the ends never read the {delivered} datagrams sent before the cut"
        );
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
    handshakes_follow_each_reopening(1, &[], None).await;
}

/// A datagram the relay sent before the link went down, read only after the change
/// was noticed, is no sign that the relay carries again. The test must not let it
/// use up the handshake before the relay really carries (#1088).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_from_before_the_cut_read_late_leaves_the_handshake_for_the_relay() {
    handshakes_follow_each_reopening(1, &[], Some(Duration::from_millis(500))).await;
}

/// Notices come while the relay does not carry yet, the later one 134 ms after the
/// first, as in the outage run that took 2.5 s: the fresh handshake still follows the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notices_before_the_relay_carries_do_not_use_up_the_handshake() {
    let between = [Duration::ZERO, Duration::from_millis(134)];
    handshakes_follow_each_reopening(1, &between, None).await;
}

/// A relay link that flaps twice starts a fresh handshake each time it carries again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_return_of_a_flapping_relay_link_starts_a_handshake() {
    handshakes_follow_each_reopening(2, &[Duration::ZERO], None).await;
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
/// with no further packets arriving (J1487-7, J1551 M3).
///
/// Runs over `Session::Tcp` (which has no background QUIC ACKs or keepalives) so that
/// swallowing `known.seen` during the cooldown leaves `arrivals()` unchanged after 1 s
/// and fails this test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_arrival_within_one_second_of_a_start_waits_then_starts() {
    let (mut pair, _underlay_txs) = start_tcp_pair().await;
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

    // Second change immediately after (< 1 s) with ONE datagram per end, then total silence.
    pair.notice(false);
    // sleep: let carry::watch record each end's pre-arrival baseline before the single datagram arrives.
    tokio::time::sleep(Duration::from_millis(50)).await;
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

/// Start two ends connected over a real `Session::Tcp` relay (with no background QUIC ACKs).
async fn start_tcp_pair() -> (RelayedPair, Vec<watch::Sender<bool>>) {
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
        let carrier = TcpFallback::leaf(
            Arc::new(move || {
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
            Arc::new(move || {
                lock(&authority)
                    .issue(Purpose::Host(HostId([label; 16])))
                    .try_into()
            }),
        );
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
    (pair, underlay_txs)
}

/// A pair registered on a relay that never connects waits; once both ends link it no longer
/// does, and a peer that was never registered never waits (#837).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registered_pair_waits_until_its_relay_link_forms() {
    let engine = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (events, _events) = mpsc::channel(64);
    let (_underlay, underlay) = watch::channel(true);
    let unreachable = RelayPaths::start_stream(
        PairSecret::from_private(&[43; 32]).unwrap(),
        engine.local_addr().unwrap().port(),
        "relay.example.org".into(),
        TcpFallback {
            open: Arc::new(|| Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })),
            auth: StreamAuth::Leaf(Arc::new(|| Err(io::ErrorKind::NotConnected.into()))),
        },
        events,
        underlay,
    );
    let peer = dataplane::Peer {
        key: PairSecret::from_private(&[44; 32]).unwrap().public(),
        previous_key: None,
        previous_active: false,
        addresses: crate::policy::model::Addresses {
            ipv4: Ipv4Addr::new(10, 254, 0, 44),
            ipv6: "fd01::2".parse().unwrap(),
        },
        endpoint: None,
        candidates: Vec::new(),
        ipv4_only: false,
        side_port: false,
    };
    unreachable
        .relay_with_endpoint(&mut Recorder::default(), HostId([44; 16]), &peer)
        .await
        .unwrap();
    assert!(unreachable.waiting(HostId([44; 16])));
    assert!(!unreachable.waiting(HostId([45; 16])));
    unreachable.shutdown(false).await;

    let (pair, _underlay_txs) = start_tcp_pair().await;
    for (end, peer) in pair.ends.iter().zip([2_u8, 1]) {
        assert!(
            !end.paths.waiting(HostId([peer; 16])),
            "a linked pair waits for nothing"
        );
    }
    pair.close().await;
}

/// A TCP relay (`Session::Tcp`) counts incoming datagrams and notices on `Live::arrived`,
/// so carrying again after a network change starts fresh handshakes there too (J1487-7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tcp_relay_that_carries_again_starts_the_handshake() {
    let (mut pair, _underlay_txs) = start_tcp_pair().await;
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
    pair.close().await;
}

/// Build a `Shared` with one real `Live` QUIC relay connection and `count` synthetic peers
/// active on it (sharing one loopback `ShimSocket` so 4,096 peers stay well under `ulimit -n`).
/// Returns `(shared, live, relay, endpoint, total_rehandshakes, per_peer_asked)`; a peer is
/// in `per_peer_asked` before it is in `total_rehandshakes`.
async fn many_peers_fixture(
    count: usize,
) -> (
    Arc<Shared>,
    Arc<Live>,
    Relay,
    quinn::Endpoint,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<HostId>>>,
) {
    let mut authority = Authority::new();
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        authority.issue(Purpose::Relay("r.example.org")),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let client_cfg = infraternal_plugin_relay::tls::client_config(
        authority.issue(Purpose::Host(HostId([1; 16]))),
    )
    .unwrap();
    let endpoint = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let (client, _notices) = infraternal_plugin_relay::client::Client::connect(
        &endpoint,
        client_cfg.clone(),
        relay.local_addr().unwrap(),
        "r.example.org",
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let spec = RelaySpec {
        lookup_port: None,
        address: Some(relay.local_addr().unwrap()),
        websocket: false,
        name: "r.example.org".into(),
    };
    let target = slots::Target {
        spec: spec.clone(),
        standby_for: None,
        staged: false,
    };
    let live = Arc::new(Live::new(
        0,
        Session::Quic(Box::new(client)),
        target.clone(),
    ));
    let engine = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let engine_port = engine.local_addr().unwrap().port();
    let shared_socket = Arc::new(ShimSocket::bind(engine_port).unwrap());
    let total = Arc::new(AtomicUsize::new(0));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let secret = PairSecret::from_private(&[9; 32]).unwrap();
    let mut peers = HashMap::with_capacity(count);
    for i in 0..count {
        let mut id = [0_u8; 16];
        id[14..16].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
        let host = HostId(id);
        let total = total.clone();
        let asked = asked.clone();
        let mut state = PeerState::new(1);
        // Production sets `active` only from an existing link (J1870 N2).
        let link = LinkId(u32::try_from(i + 1).unwrap());
        state.links[0] = Some(link);
        state.active = Some((0, link));
        let peer = Arc::new(Peer {
            host,
            probe_registration: NEXT_PROBE_REGISTRATION.fetch_add(1, Ordering::Relaxed),
            key: PairSecret::from_private(&[10; 32]).unwrap().public(),
            both_start: true,
            prepare_handshake: Arc::new(|| Ok(())),
            handshake_starter: Arc::new(|| {}),
            // Record the peer before counting it: a test that sees the count
            // reach N reads all N peers, never one still on its way (#1095).
            rehandshake: Arc::new(move || {
                lock(&asked).push(host);
                total.fetch_add(1, Ordering::SeqCst);
            }),
            route_mtu_updater: Arc::new(|_| Ok(())),
            use_direct: Mutex::new(Vec::new()),
            restore: Arc::new(|| Ok(())),
            socket: shared_socket.clone(),
            ingress: Mutex::default(),
            ingress_revision: AtomicU64::new(0),
            route_mtu_generation: Mutex::new(0),
            state: Mutex::new(state),
            active: RwLock::new(None),
            relay_ready: AtomicBool::new(false),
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
        peers.insert(host, peer);
    }
    let (events, _rx) = mpsc::channel(16);
    let shared = Arc::new(Shared {
        local: secret.public(),
        secret,
        wg_port: engine_port,
        quic: Some(QuicDial {
            endpoint: endpoint.clone(),
            config: Arc::new(move || Ok(client_cfg.clone())),
        }),
        underlay: None,
        network: watch::channel(NetworkChange::default()).0,
        carry: carry::Budget::new(1),
        fallback: None,
        https_registrations: connection::HttpsRegistrations::default(),
        relays: vec![watch::channel(Some(target)).0],
        desired: RwLock::new(vec![spec]),
        list_revision: watch::channel(0).0,
        list_revision_now: AtomicU64::new(0),
        proved_revision: Mutex::new(None),
        proved_relays: RwLock::default(),
        unreachable: std::sync::Mutex::default(),
        proved_generation: AtomicU64::new(0),
        stage_traffic: connection::StageTraffic::default(),
        slot_changed: tokio::sync::Notify::new(),
        usage_changed: tokio::sync::watch::channel(()).0,
        live: vec![RwLock::new(Some(live.clone()))],
        peers: RwLock::new(peers),
        events,
        counters: Counters::default(),
        epoch: Instant::now(),
        tokens: AtomicU64::new(1),
        probes: OnceLock::new(),
    });
    (shared, live, relay, endpoint, total, asked)
}

/// A parked candidate loses its receive socket when the relay pool goes away.
#[tokio::test]
async fn parked_candidate_drops_with_relay_pool() {
    let (shared, live, relay, endpoint, _, _) = many_peers_fixture(1).await;
    shared.set_list_revision(1);
    let mut payload = [0; direct_probe::KEEPALIVE_LEN + 1];
    payload[0] = 4;
    let socket = {
        let peers = read(&shared.peers);
        let peer = peers.values().next().unwrap();
        Arc::downgrade(&ingress::source(&shared, peer, &live, LinkId(1), &payload).unwrap())
    };
    let pool = Arc::downgrade(&shared);
    let paths = RelayPaths {
        shared,
        drivers: Mutex::default(),
        shims: Mutex::default(),
        add_peer_lock: tokio::sync::Mutex::default(),
        stopped: AtomicBool::new(false),
    };
    drop(paths);
    let dropped = tokio::time::timeout(Duration::from_secs(1), async {
        while pool.strong_count() != 0 || socket.strong_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        dropped.is_ok(),
        "dropping the relay pool must also close its candidate socket"
    );
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// Publish a direct move during the gap between relay connections. A queued
/// carry-again start must leave that direct handshake alone.
#[tokio::test]
async fn direct_move_wins_over_queued_relay_rehandshake() {
    let (shared, live, relay, endpoint, total, _) = many_peers_fixture(1).await;
    let peer = read(&shared.peers).values().next().unwrap().clone();
    let link = LinkId(1);
    *write(&peer.active) = Some((live.clone(), link));
    carry::rehandshake_on_relay(peer.clone(), live.clone()).await;
    assert_eq!(total.load(Ordering::SeqCst), 1);

    let target = (Ipv4Addr::LOCALHOST, 51820).into();
    let moves = Arc::new(AtomicUsize::new(0));
    lock(&peer.use_direct).push((target, {
        let moves = moves.clone();
        Arc::new(move || {
            moves.fetch_add(1, Ordering::SeqCst);
            Ok(Some(Box::pin(async { Some(true) })))
        })
    }));
    let turn = peer.publishing.lock().await;
    let queued = tokio::spawn(carry::rehandshake_on_relay(peer.clone(), live));
    {
        let mut state = lock(&peer.state);
        state.active = None;
        let mut direct = PairDirectState::new(target, false);
        direct.enter_direct();
        state.direct = Some(direct);
    }
    drop(turn);
    queued.await.unwrap();
    assert_eq!(total.load(Ordering::SeqCst), 1);

    *write(&peer.active) = None;
    publish(&shared, &peer, false).await;
    publish(&shared, &peer, false).await;
    assert_eq!(moves.load(Ordering::SeqCst), 1);
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// A failed direct proof may have already queued settle when the same peer is re-added.
/// That settle must never publish the old relay shim.
#[tokio::test]
async fn retired_peer_cannot_publish_after_same_key_replacement() {
    let pair = RelayedPair::start_quic(false).await;
    let first = &pair.ends[0];
    let shared = &first.paths.shared;
    let host = HostId([2; 16]);
    let retired = read(&shared.peers).get(&host).unwrap().clone();
    let key = retired.key;
    {
        let mut state = lock(&retired.state);
        assert!(state.links[0].is_some());
        // A direct attempt temporarily clears the selected relay but keeps its link.
        state.active = None;
    }
    let (resume, delayed) = tokio::sync::oneshot::channel();
    let publication = tokio::spawn({
        let shared = shared.clone();
        let retired = retired.clone();
        async move {
            delayed.await.unwrap();
            settle(&shared, &retired).await;
        }
    });
    first.paths.release(host).await;
    first
        .paths
        .relay_with_endpoint(
            &mut Recorder::default(),
            host,
            &dataplane::Peer {
                key,
                previous_key: None,
                previous_active: false,
                addresses: crate::policy::model::Addresses {
                    ipv4: Ipv4Addr::new(10, 254, 0, 1),
                    ipv6: "fd01::2".parse().unwrap(),
                },
                endpoint: None,
                candidates: Vec::new(),
                ipv4_only: false,
                side_port: false,
            },
        )
        .await
        .unwrap();
    let current = read(&shared.peers).get(&host).unwrap().clone();
    assert_eq!(current.key, retired.key);
    assert!(!Arc::ptr_eq(&current, &retired));
    resume.send(()).unwrap();
    publication.await.unwrap();
    let republished = read(&retired.active).is_some();
    pair.close().await;
    assert!(!republished, "retired registration published its old shim");
}

/// Releasing a pair waits for its running engine write. A write queued behind it, a later
/// publication, a relay start and the waiting proof then do nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_ends_every_engine_write_of_the_old_registration() {
    let pair = RelayedPair::start_quic(false).await;
    let paths = &pair.ends[0].paths;
    let shared = &paths.shared;
    let host = HostId([2; 16]);
    let old = read(&shared.peers).get(&host).unwrap().clone();
    let carrier = live(shared, 0).unwrap();
    let before = pair.ends[0].recorder.rehandshakes();

    // A direct move whose proof never ends by itself.
    let (watching, dropped) = tokio::sync::oneshot::channel::<()>();
    await_proof(
        shared,
        &old,
        ProofToken {
            epoch: 1,
            address: (Ipv4Addr::LOCALHOST, 9).into(),
        },
        Box::pin(async move {
            let _watching = watching;
            pending::<Option<bool>>().await
        }),
    );
    let (entered, running) = tokio::sync::oneshot::channel();
    let (finish, finished) = std::sync::mpsc::channel::<()>();
    let write_one = tokio::spawn({
        let old = old.clone();
        async move {
            old.engine_write(move || {
                let _ = entered.send(());
                let _ = finished.recv();
            })
            .await
        }
    });
    running.await.unwrap();
    let mut release = Box::pin(paths.release(host));
    // sleep: long enough for a release that did not wait to return.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut release)
            .await
            .is_err(),
        "release must wait for the running write"
    );
    finish.send(()).unwrap();
    release.await;
    assert_eq!(write_one.await.unwrap(), Some(()));
    assert_eq!(old.engine_write(|| ()).await, None);
    assert!(dropped.await.is_err(), "the waiting proof was dropped");

    *write(&old.active) = Some((carrier.clone(), LinkId(1)));
    carry::rehandshake_on_relay(old.clone(), carrier).await;
    publish(shared, &old, true).await;
    request_everywhere(shared, &old).await;
    assert_eq!(pair.ends[0].recorder.rehandshakes(), before);
    assert_eq!(lock(&old.state).requested, vec![false; shared.relays.len()]);
    pair.close().await;
}

/// An answer updates only the pair registration that sent the probe, even when
/// two peers list the same address or the sender's registration was replaced.
#[tokio::test]
async fn a_probe_answer_only_updates_its_current_pair() {
    let (shared, _, relay, endpoint, _, _) = many_peers_fixture(2).await;
    let peers: Vec<_> = read(&shared.peers).values().cloned().collect();
    let target = (Ipv4Addr::LOCALHOST, 51820).into();
    for peer in &peers {
        lock(&peer.state).direct = Some(PairDirectState::new(target, true));
    }
    let owner = ProbeOwner {
        host: peers[0].host.0,
        registration: peers[0].probe_registration,
    };
    let answer = Answer {
        owner: Some(owner),
        endpoint: target,
        rtt: Duration::from_millis(10),
        lost: false,
    };
    apply_direct(
        &shared,
        &Answer {
            owner: Some(ProbeOwner {
                registration: u64::MAX,
                ..owner
            }),
            ..answer
        },
    );
    for peer in &peers {
        assert!(
            lock(&peer.state)
                .direct
                .as_ref()
                .unwrap()
                .samples()
                .median()
                .is_none()
        );
    }
    apply_direct(&shared, &answer);
    assert_eq!(
        lock(&peers[0].state)
            .direct
            .as_ref()
            .unwrap()
            .samples()
            .median(),
        Some(answer.rtt)
    );
    assert!(
        lock(&peers[1].state)
            .direct
            .as_ref()
            .unwrap()
            .samples()
            .median()
            .is_none()
    );
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// A failed direct move during the relay's settle delay needs a new shim preparation.
#[tokio::test]
async fn failed_direct_move_prepares_relay_again_during_settle() {
    let (shared, _, relay, endpoint, _, _) = many_peers_fixture(1).await;
    tokio::time::pause();
    let (prepared, mut preparations) = mpsc::unbounded_channel();
    let peer = {
        let mut peers = write(&shared.peers);
        let peer = peers.values_mut().next().unwrap();
        Arc::get_mut(peer).unwrap().prepare_handshake = Arc::new(move || {
            prepared.send(()).unwrap();
            Ok(())
        });
        peer.clone()
    };
    let link = LinkId(1);
    lock(&peer.state).links[0] = Some(link);
    publish(&shared, &peer, true).await;
    assert_eq!(preparations.recv().await, Some(()));

    let target = (Ipv4Addr::LOCALHOST, 51820).into();
    lock(&peer.use_direct).push((target, Arc::new(|| Err(io::ErrorKind::NotConnected.into()))));
    {
        let mut state = lock(&peer.state);
        state.active = None;
        let mut direct = PairDirectState::new(target, false);
        direct.enter_direct();
        state.direct = Some(direct);
    }
    publish(&shared, &peer, false).await;
    assert_eq!(
        tokio::time::timeout(SETTLE / 2, preparations.recv())
            .await
            .unwrap(),
        Some(())
    );
    assert_eq!(peer.current_relay().map(|(_, id)| id), Some(link));
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// With 4,096 peers linking after repeated network flaps within 30 s, `publish()` routes
/// fresh rehandshakes through the shared per-slot carry budget (1/s, 128 pairs per turn)
/// instead of firing 4,096 handshakes at once (J1551 P1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flapping_4096_peers_in_publish_stays_within_carry_budget() {
    let (shared, _live, relay, endpoint, total, _asked) = many_peers_fixture(4_096).await;
    let watcher = tokio::spawn(carry::watch(shared.clone()));

    let started = Instant::now();
    // Simulate three rapid network flaps within 30 s and every peer linking via publish().
    for flap in 0..3 {
        shared.network.send_modify(|n| {
            n.changes += 1;
            n.wakes += 1;
            n.at = Some(Instant::now());
        });
        let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
        for peer in &peers {
            if flap > 0 {
                // Force publish() to see a new link transition on each flap.
                *write(&peer.active) = None;
            }
            publish(&shared, peer, true).await;
        }
    }

    // sleep: allow publish() SETTLE (10 ms) + at least one carry turn.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let first_elapsed = started.elapsed();
    let in_first_window = total.load(Ordering::SeqCst);
    let first_secs = usize::try_from(first_elapsed.as_secs()).unwrap_or(usize::MAX);
    let first_cap = first_secs.saturating_add(1).saturating_mul(carry::PAIRS);
    assert!(
        in_first_window > 0 && in_first_window <= first_cap && in_first_window < 4_096,
        "4,096 flapping peers must stay within {first_cap} fresh handshakes in {first_elapsed:?}, got {in_first_window}"
    );

    // sleep: allow at least one more 1 s turn to fire and verify cumulative progress stays bounded.
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    let second_elapsed = started.elapsed();
    let after_second_window = total.load(Ordering::SeqCst);
    let second_secs = usize::try_from(second_elapsed.as_secs()).unwrap_or(usize::MAX);
    let second_cap = second_secs.saturating_add(1).saturating_mul(carry::PAIRS);
    assert!(
        after_second_window > in_first_window
            && after_second_window <= second_cap
            && after_second_window < 4_096,
        "cumulative handshakes must advance bounded by {second_cap} in {second_elapsed:?}: first={in_first_window}, second={after_second_window}"
    );

    watcher.abort();
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// First stale replacement reconnects immediately (0 ms); repeated rapid flaps back off
/// exponentially up to 8 s (J1551 P1).
#[test]
fn stale_replacement_backoff_starts_immediate_then_bounds_flaps() {
    assert_eq!(stale_backoff(0), Duration::ZERO);
    assert_eq!(stale_backoff(1), Duration::ZERO);
    assert_eq!(stale_backoff(2), Duration::from_millis(500));
    assert_eq!(stale_backoff(3), Duration::from_secs(1));
    assert_eq!(stale_backoff(4), Duration::from_secs(2));
    assert_eq!(stale_backoff(5), Duration::from_secs(4));
    assert_eq!(stale_backoff(6), Duration::from_secs(8));
    assert_eq!(stale_backoff(20), Duration::from_secs(8));
}

/// Whether the thread at `/proc/self/task/<id>` waits in a futex: a blocked mutex lock.
#[cfg(target_os = "linux")]
fn waits_in_futex(task: &str) -> bool {
    std::fs::read_to_string(format!("{task}/syscall"))
        .ok()
        .and_then(|line| line.split_whitespace().next()?.parse::<i64>().ok())
        .is_some_and(|number| number == nix::libc::SYS_futex)
}

/// The fixture records a rehandshaked peer before it counts it, so a test that sees
/// the count reach N reads all N peers (#1095). The test holds the record, runs the
/// callback on its own thread, and looks at the count once that thread is blocked on
/// the record: a callback that counted first has counted already.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fixture_records_a_rehandshaked_peer_before_it_counts_it() {
    let (shared, _live, relay, endpoint, total, asked) = many_peers_fixture(1).await;
    let peer = read(&shared.peers).values().next().unwrap().clone();
    let rehandshake = peer.rehandshake.clone();
    let record = lock(&asked);
    let (task_tx, task_rx) = std::sync::mpsc::channel();
    let caller = std::thread::spawn(move || {
        let task = std::fs::read_link("/proc/thread-self").unwrap();
        task_tx.send(format!("/proc/{}", task.display())).unwrap();
        rehandshake();
    });
    let task = task_rx.recv().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !waits_in_futex(&task) {
        assert!(
            Instant::now() < deadline,
            "the callback never blocked on the record"
        );
        std::thread::yield_now();
    }
    assert_eq!(
        total.load(Ordering::SeqCst),
        0,
        "the fixture counted a peer before recording it"
    );
    drop(record);
    caller.join().unwrap();
    assert_eq!(total.load(Ordering::SeqCst), 1);
    assert_eq!(*lock(&asked), [peer.host]);
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// With more than [`carry::PAIRS`] (128) active peers on a relay, each `carry::start` turn
/// asks exactly 128 peers and rotates the cursor across turns so every peer is served
/// without starvation (J1551 M2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carry_start_caps_at_128_peers_and_rotates_cursor() {
    let peer_count = 300;
    let (shared, live, relay, endpoint, total, asked) = many_peers_fixture(peer_count).await;
    for (i, peer) in read(&shared.peers).values().enumerate() {
        *write(&peer.active) = Some((live.clone(), LinkId(u32::try_from(i + 1).unwrap())));
    }

    let (asked1, cursor1) = carry::start(&shared, &live, None, None);
    assert_eq!(
        asked1,
        carry::PAIRS,
        "first turn must cap at PAIRS ({})",
        carry::PAIRS
    );
    let (asked2, cursor2) = carry::start(&shared, &live, cursor1, None);
    assert_eq!(asked2, carry::PAIRS, "second turn must cap at PAIRS");
    let (asked3, _cursor3) = carry::start(&shared, &live, cursor2, None);
    assert_eq!(asked3, carry::PAIRS, "third turn must cap at PAIRS");

    let expected_total = 3 * carry::PAIRS;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && total.load(Ordering::SeqCst) < expected_total {
        // sleep: wait for spawned blocking rehandshake callbacks to finish.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(total.load(Ordering::SeqCst), expected_total);

    let unique: std::collections::HashSet<HostId> = lock(&asked).iter().copied().collect();
    assert_eq!(
        unique.len(),
        peer_count,
        "three 128-peer turns (384 asks) must rotate across all {peer_count} peers"
    );

    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// When 10 peers settle staggered across ~100 ms after a relay reconnect, the per-slot
/// token bucket (128/s) lets all 10 rehandshake within that same second instead of
/// making peers 2..10 wait a full second behind the first peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_peers_settling_within_100ms_all_rehandshake_within_one_second() {
    let peer_count = 10;
    let (shared, _live, relay, endpoint, total, asked) = many_peers_fixture(peer_count).await;
    let watcher = tokio::spawn(carry::watch(shared.clone()));

    shared.network.send_modify(|n| {
        n.changes += 1;
        n.wakes += 1;
        n.at = Some(Instant::now());
    });

    let started = Instant::now();
    let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
    for (idx, peer) in peers.iter().enumerate() {
        if idx > 0 {
            // sleep: stagger peer link settlement across 90 ms (within 100 ms).
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        publish(&shared, peer, true).await;
    }

    // Wait up to 650 ms from start (strictly under the 1 s EVERY window) for all 10 distinct peers.
    let deadline = started + Duration::from_millis(650);
    while Instant::now() < deadline {
        let unique: std::collections::HashSet<HostId> = lock(&asked).iter().copied().collect();
        if unique.len() >= peer_count {
            break;
        }
        // sleep: poll until all 10 settled peers finish their rehandshake callbacks.
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let elapsed = started.elapsed();
    let fired = total.load(Ordering::SeqCst);
    let unique: std::collections::HashSet<HostId> = lock(&asked).iter().copied().collect();
    assert_eq!(
        unique.len(),
        peer_count,
        "all {peer_count} distinct peers settling within 100 ms must rehandshake within 1 s, got {} ({fired} total) in {elapsed:?}",
        unique.len()
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "all {peer_count} peers must finish inside the first second, took {elapsed:?}"
    );

    watcher.abort();
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}

/// An idle relay link wakes no size check. Traffic starts one, at most once a second, and the
/// check ends with its connection when the paths stop (#580, D81).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_size_check_follows_traffic_and_ends_with_its_connection() {
    let mut pair = RelayedPair::start_quic(false).await;
    let checks = |shared: &Shared| shared.carry.mtu_timer_ticks.load(Ordering::Relaxed);
    let shared = pair.ends[0].paths.shared.clone();
    // sleep: an idle span that the old one-second poll would show up in.
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(checks(&shared), 0, "an idle link must not check its size");
    pair.stream(Duration::from_millis(1_500), |_| false).await;
    let seen = checks(&shared);
    assert!(
        (1..=3).contains(&seen),
        "1.5 s of traffic made {seen} checks"
    );

    let carrier = live(&shared, 0).unwrap();
    pair.close().await;
    let weak = Arc::downgrade(&carrier);
    drop(carrier);
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak.strong_count() > 0 {
            // sleep: let the aborted tasks drop what they hold.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("nothing may keep a closed connection alive"));
}

/// How often each end's carry watch woke so far.
fn carry_wakes(pair: &RelayedPair) -> Vec<u64> {
    pair.ends
        .iter()
        .map(|end| {
            end.paths
                .shared
                .carry
                .carry_timer_ticks
                .load(Ordering::Relaxed)
        })
        .collect()
}

/// A silent TCP carrier costs nothing between a network change and its first arrival, and that
/// arrival still starts the fresh handshakes (#580, D81).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_tcp_carrier_is_not_polled_after_a_change() {
    let (mut pair, _underlay_txs) = start_tcp_pair().await;
    let before = pair.rehandshakes();
    pair.notice(false);
    // sleep: let each watch take the notice.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let armed = carry_wakes(&pair);
    // sleep: an idle span that the old 20 ms poll would show up in about 100 times.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(carry_wakes(&pair), armed, "a silent carrier woke the watch");
    assert_eq!(pair.rehandshakes(), before);
    pair.stream(Duration::from_secs(3), |ends| {
        ends.iter()
            .zip(&before)
            .all(|(end, before)| end.recorder.rehandshakes() > *before)
    })
    .await;
    assert!(
        pair.rehandshakes()
            .iter()
            .zip(&before)
            .all(|(after, before)| after > before),
        "the first arrival must start fresh handshakes"
    );
    pair.close().await;
}

/// Measurement, run by hand: wakes of the carry watch and the size check on an idle relay link
/// (`J1691_IDLE_S` seconds, 600 by default) and in the 31 s after one change without traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a ten-minute measurement; run it by name"]
async fn measure_idle_relay_wakes() {
    let idle = std::env::var("J1691_IDLE_S")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(600);
    let measure = |pair: RelayedPair, name: &'static str, idle: u64| async move {
        // sleep: let the links settle before counting.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let checks = |pair: &RelayedPair| -> Vec<u64> {
            pair.ends
                .iter()
                .map(|end| &end.paths.shared.carry.mtu_timer_ticks)
                .map(|ticks| ticks.load(Ordering::Relaxed))
                .collect()
        };
        let (carry, size) = (carry_wakes(&pair), checks(&pair));
        // sleep: the measured idle span.
        tokio::time::sleep(Duration::from_secs(idle)).await;
        let (carry_idle, size_idle) = (carry_wakes(&pair), checks(&pair));
        if name == "quic-down" {
            pair.hop.as_ref().unwrap().carry(false);
        }
        pair.notice(false);
        // sleep: the whole watch window.
        tokio::time::sleep(Duration::from_secs(31)).await;
        let after = carry_wakes(&pair);
        eprintln!(
            "RELAY_WAKES carrier={name} idle_s={idle} carry={carry:?}->{carry_idle:?} size={size:?}->{size_idle:?} after_change={carry_idle:?}->{after:?}"
        );
        pair.close().await;
    };
    let quic = RelayedPair::start_quic(false).await;
    let down = RelayedPair::start_quic(true).await;
    let (tcp, _underlay_txs) = start_tcp_pair().await;
    tokio::join!(
        measure(quic, "quic", idle),
        measure(down, "quic-down", 0),
        measure(tcp, "tcp", idle)
    );
}

/// A newly listed address that failed is skipped only under the list that named it, and
/// it comes back when the old address fails too (#705 J1825 F2). A late failure from an
/// older list leaves the newer list's entries alone (J1870 N1).
#[tokio::test]
async fn failed_replacement_address_is_skipped_until_the_list_changes() {
    let (shared, live, _relay, _endpoint, _, _) = many_peers_fixture(0).await;
    let current = live.target.spec.clone();
    let old = current.address.unwrap();
    let new = SocketAddr::from((old.ip(), old.port().wrapping_add(1)));
    *write(&shared.desired) = vec![RelaySpec {
        address: Some(new),
        ..current.clone()
    }];
    shared.set_list_revision(1);
    assert_eq!(
        rotation::newer_address(&shared, &current, current.address),
        Some(new)
    );
    rotation::mark_unreachable(&shared, 1, &current.name, new);
    assert_eq!(
        rotation::newer_address(&shared, &current, current.address),
        None
    );
    rotation::forget_unreachable(&shared, &current.name);
    assert_eq!(
        rotation::newer_address(&shared, &current, current.address),
        Some(new)
    );
    rotation::mark_unreachable(&shared, 1, &current.name, new);
    shared.set_list_revision(2);
    assert_eq!(
        rotation::newer_address(&shared, &current, current.address),
        Some(new)
    );
    // A dial that started under revision 1 and fails late cannot clear revision 2's entry.
    rotation::mark_unreachable(&shared, 2, &current.name, new);
    rotation::mark_unreachable(&shared, 1, &current.name, old);
    assert_eq!(
        rotation::newer_address(&shared, &current, current.address),
        None
    );
    // A named relay redialed at a fresh DNS answer: the list's address is the one the
    // carrier reached, so nothing is newer even though the selection-time spec differs.
    assert_eq!(rotation::newer_address(&shared, &current, Some(new)), None);
    assert_eq!(live.dialed, current.address);
    // A named relay reconnected at a fresh DNS answer that differs from the list's address:
    // the carrier was selected with that list address, so it is not newer (J1870 N4). A new
    // revision clears the skip list first, so only the selection rule can answer `None`.
    shared.set_list_revision(3);
    let fresh = SocketAddr::from((old.ip(), old.port().wrapping_add(2)));
    assert_eq!(
        rotation::newer_address(&shared, &current, Some(fresh)),
        Some(new)
    );
    let selected = RelaySpec {
        address: Some(new),
        ..current.clone()
    };
    assert_eq!(
        rotation::newer_address(&shared, &selected, Some(fresh)),
        None
    );
    // A later list that names another address still asks for it.
    let moved = SocketAddr::from((old.ip(), old.port().wrapping_add(3)));
    *write(&shared.desired) = vec![RelaySpec {
        address: Some(moved),
        ..current.clone()
    }];
    shared.set_list_revision(4);
    assert_eq!(
        rotation::newer_address(&shared, &selected, Some(fresh)),
        Some(moved)
    );
}

/// A carrier in the saved list takes the lock-free exit and gets no receive source. The
/// cached answer is read again once the saved list changes (#705 J1825).
#[tokio::test]
async fn saved_carrier_gets_no_receive_source_until_the_saved_list_changes() {
    let (shared, live, relay, endpoint, _, _) = many_peers_fixture(1).await;
    let paths = RelayPaths {
        shared: shared.clone(),
        drivers: Mutex::default(),
        shims: Mutex::default(),
        add_peer_lock: tokio::sync::Mutex::default(),
        stopped: AtomicBool::new(false),
    };
    let (host, peer) = read(&shared.peers)
        .iter()
        .next()
        .map(|(host, peer)| (*host, peer.clone()))
        .unwrap();
    let mut payload = [0; direct_probe::KEEPALIVE_LEN + 1];
    payload[0] = 4;
    paths.record_saved_list();
    shared.set_list_revision(1);
    assert!(ingress::source(&shared, &peer, &live, LinkId(1), &payload).is_none());
    assert!(!paths.awaits_replacement_input(host));
    paths.prove_startup_replacement();
    assert!(ingress::source(&shared, &peer, &live, LinkId(1), &payload).is_some());
    assert!(paths.awaits_replacement_input(host));
    drop(paths);
    endpoint.close(0_u32.into(), b"done");
    relay.close().await;
}
