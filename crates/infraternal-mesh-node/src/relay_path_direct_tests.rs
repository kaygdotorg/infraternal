//! Direct-path recovery tests on real loopback sockets and a real relay (#580, Slice D).
//!
//! Covers candidate probing, own-address exclusion, updating addresses without restarting
//! the relay, handshake-proven moves, J1487-1 expiring back-off and stale-proof rejection,
//! and probe load against the 64 pongs/s responder cap.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::handshake_admission::{PeerAdmission, PeerAdmissionUdpReceiver};
use gotatun::{
    packet::{Packet, PacketBufPool},
    udp::{
        UdpRecv, UdpSend as _, UdpTransportFactory, UdpTransportFactoryParams,
        socket::UdpSocketFactory,
    },
};
use infraternal_plugin_relay::{
    relay::{Limits, Relay},
    testing::{Authority, Purpose},
};
use std::sync::Condvar;
use tokio::sync::RwLock as AsyncRwLock;

/// Programmable proof outcome for direct moves in tests.
#[derive(Clone, Default)]
enum ProofMode {
    /// Data plane does not prove direct moves (kernel engine).
    #[default]
    None,
    /// Proof completes immediately with the given result.
    Immediate(bool),
    /// Proof blocks until released with a result, so tests can trigger a network change
    /// or return to relay while a proof is in flight (J1487-1).
    Gated(Arc<(Mutex<Option<bool>>, Condvar)>),
    /// Direct move itself fails before a proof starts (P2-7).
    Error,
    /// The engine drops the proof before it finishes (`None`), superseding it without back-off.
    Superseded,
}

/// Where each end was told to move its engine's endpoint for the peer, and how its
/// direct-move handshake proof behaves.
#[derive(Clone, Default)]
struct Moves(Arc<Mutex<Vec<SocketAddr>>>, ProofMode);

impl EndpointUpdater for Moves {
    fn direct_move(&self, peer: &dataplane::Peer) -> io::Result<Option<DirectMove>> {
        let mode = self.1.clone();
        if matches!(mode, ProofMode::None) {
            return Ok(None);
        }
        let (moves, to) = (self.0.clone(), peer.endpoint.unwrap());
        Ok(Some(Arc::new(move || {
            lock(&moves).push(to);
            if matches!(mode, ProofMode::Error) {
                return Err(io::Error::other("simulated direct move failure"));
            }
            let mode = mode.clone();
            let proof: DirectProof = Box::pin(async move {
                match mode {
                    ProofMode::None | ProofMode::Error => Some(true),
                    ProofMode::Immediate(proven) => Some(proven),
                    ProofMode::Superseded => None,
                    ProofMode::Gated(gate) => tokio::task::spawn_blocking(move || {
                        let (state, wake) = &*gate;
                        let mut guard = state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        while guard.is_none() {
                            guard = wake
                                .wait(guard)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        Some(guard.unwrap_or(false))
                    })
                    .await
                    .unwrap_or(Some(false)),
                }
            });
            Ok(proof)
        })))
    }

    fn handshake_preparer(
        &self,
        _peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        Ok(Arc::new(|| Ok(())))
    }
    fn handshake_starter(&self, peer: &dataplane::Peer) -> io::Result<Arc<dyn Fn() + Send + Sync>> {
        let (moves, to) = (self.0.clone(), peer.endpoint.unwrap());
        Ok(Arc::new(move || lock(&moves).push(to)))
    }
    fn route_mtu_updater(&self, _peer: &dataplane::Peer) -> RouteMtuUpdater {
        Arc::new(|_| Ok(()))
    }
    fn restorer(
        &self,
        peer: &dataplane::Peer,
    ) -> io::Result<Arc<dyn Fn() -> io::Result<()> + Send + Sync>> {
        let (moves, to) = (self.0.clone(), peer.endpoint);
        Ok(Arc::new(move || {
            lock(&moves).extend(to);
            Ok(())
        }))
    }
}

/// One end's engine socket: it answers probes as the engine's receive guard does.
struct End {
    address: SocketAddr,
    socket: gotatun::udp::socket::UdpSocket,
    probes: DirectProbes,
    answers: mpsc::Receiver<Answer>,
    admission: Arc<AsyncRwLock<PeerAdmission>>,
}

impl End {
    /// An end on a loopback port, with the private key made of `key`.
    async fn start(key: u8) -> Self {
        // Where the system may not list other processes' sockets, it refuses a socket on
        // one address; the IPv4 wildcard is accepted, and the tests use its loopback.
        let listen = if cfg!(target_os = "macos") {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        let params = UdpTransportFactoryParams {
            addr: Some(listen.into()),
            port: 0,
            #[cfg(target_os = "linux")]
            fwmark: None,
        };
        let (send, receive) = UdpSocketFactory::default().bind(&params).await.unwrap();
        let port = send.local_addr().unwrap().port();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let admission = Arc::new(AsyncRwLock::new(PeerAdmission::new(StaticSecret::from(
            [key; 32],
        ))));
        // Far apart, as the random seeds of real nodes are.
        let (probes, answers) = DirectProbes::new(send.clone(), u64::from(key) << 32);
        admission.write().await.set_probes(probes.clone());
        let mut receiver = PeerAdmissionUdpReceiver::new(receive, Arc::clone(&admission));
        tokio::spawn(async move {
            let mut buffer = <PeerAdmissionUdpReceiver as UdpRecv>::RecvManyBuf::default();
            let mut pool = PacketBufPool::new(8);
            let mut packets = Vec::new();
            while receiver
                .recv_many_from(&mut buffer, &mut pool, &mut packets)
                .await
                .is_ok()
            {
                packets.clear();
            }
        });
        Self {
            address,
            socket: send,
            probes,
            answers,
            admission,
        }
    }
}

/// An end's index as the byte its test identifiers are made of.
fn node(index: usize) -> u8 {
    u8::try_from(index).unwrap()
}

/// Which address each end lists as the other's candidate.
#[derive(Clone, Copy)]
enum Listed {
    /// The other end's real address.
    Other,
    /// The listing end's own address.
    Own,
    /// An address nobody answers at.
    Nobody,
}

/// One restarted end of a pair saved as relayed.
struct Running {
    /// The other end as its configuration describes it.
    peer: dataplane::Peer,
    paths: RelayPaths,
    events: mpsc::Receiver<Event>,
    moves: Moves,
    socket: gotatun::udp::socket::UdpSocket,
    shim: SocketAddr,
    /// The end's receive guard, which decides whose direct probes it answers.
    admission: Arc<AsyncRwLock<PeerAdmission>>,
    /// The other end's address: its only candidate that answers.
    other: SocketAddr,
    /// Whether the end's last event said the direct path carries the pair.
    direct: bool,
}

/// Two restarted ends whose pair is saved as relayed, with the relay between them. The
/// configured endpoint of both never answers; each lists the address `listed` picks,
/// from the end's own address and the other's, as its candidate.
struct Restarted {
    ends: Vec<Running>,
    relay: Relay,
    _dead: std::net::UdpSocket,
    _silent: std::net::UdpSocket,
}

impl Restarted {
    /// Start the relay and both ends, each told to relay the saved pair at once.
    async fn start(proof: ProofMode, listed: Listed) -> Self {
        let mut authority = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            authority.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let reached = relay.local_addr().unwrap();
        // The configured endpoint of both: bound, never read.
        let dead = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dead_address = dead.local_addr().unwrap();
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let silent_address = silent.local_addr().unwrap();
        let ends = [End::start(31).await, End::start(32).await];
        let addresses = [ends[0].address, ends[1].address];
        let secrets = [[31_u8; 32], [32_u8; 32]];
        let mut running = Vec::new();
        for (index, end) in ends.into_iter().enumerate() {
            let other = 1 - index;
            let candidate = match listed {
                Listed::Other => addresses[other],
                Listed::Own => addresses[index],
                Listed::Nobody => silent_address,
            };
            {
                let mut admission = end.admission.write().await;
                admission.set_configured_endpoints([dead_address]);
                // Probes are answered from the other end's real address too.
                admission.set_probe_sources([candidate, addresses[other]]);
            }
            let (events, receiver) = mpsc::channel(256);
            let paths = RelayPaths::start(
                PairSecret::from_private(&secrets[index]).unwrap(),
                end.address.port(),
                vec![RelaySpec {
                    lookup_port: None,
                    address: Some(reached),
                    websocket: false,
                    name: "relay.example.org".into(),
                }],
                authority.issue(Purpose::Host(HostId([node(index) + 1; 16]))),
                events,
            )
            .unwrap()
            .with_direct_probes(end.probes.clone(), end.answers);
            let mut moves = Moves(Arc::default(), proof.clone());
            let peer = dataplane::Peer {
                key: PairSecret::from_private(&secrets[other]).unwrap().public(),
                previous_key: None,
                previous_active: false,
                addresses: crate::policy::model::Addresses {
                    ipv4: "10.254.0.2".parse().unwrap(),
                    ipv6: "fd01::2".parse().unwrap(),
                },
                endpoint: Some(dead_address),
                candidates: vec![candidate],
                ipv4_only: false,
                side_port: false,
            };
            // Saved as relayed: relayed at once, as after a restart.
            let shim = paths
                .relay_with_endpoint(&mut moves, HostId([2 - node(index); 16]), &peer)
                .await
                .unwrap();
            running.push(Running {
                peer,
                paths,
                events: receiver,
                moves,
                socket: end.socket,
                shim,
                admission: end.admission,
                other: addresses[other],
                direct: false,
            });
        }
        Self {
            ends: running,
            relay,
            _dead: dead,
            _silent: silent,
        }
    }

    /// Each engine sends data through its shim, which paces the direct probes, until
    /// `done` or `limit` passes.
    async fn stream(&mut self, limit: Duration, done: impl Fn(&[Running]) -> bool) {
        let started = Instant::now();
        while !done(&self.ends) && started.elapsed() < limit {
            for end in &mut self.ends {
                let mut data = [0_u8; 64];
                data[0] = 4;
                let packet = Packet::from_bytes(bytes::BytesMut::from(&data[..]));
                let _ = end.socket.send_to(packet, end.shim).await;
                while let Ok(event) = end.events.try_recv() {
                    if let Event::Active { relay, .. } = event {
                        end.direct = relay.is_none();
                    }
                }
            }
            // sleep: the pace of the stand-in data stream.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Wait, with no traffic at all, until `done` or `limit` passes.
    async fn idle_until(&mut self, limit: Duration, done: impl Fn(&[Running]) -> bool) {
        let started = Instant::now();
        loop {
            for end in &mut self.ends {
                while let Ok(event) = end.events.try_recv() {
                    if let Event::Active { relay, .. } = event {
                        end.direct = relay.is_none();
                    }
                }
            }
            if done(&self.ends) || started.elapsed() >= limit {
                return;
            }
            // sleep: the pace of reading the ends' events.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The pair's state on end `index`.
    fn pair(&self, index: usize) -> Arc<Peer> {
        let host = HostId([2 - node(index); 16]);
        let peers = read(&self.ends[index].paths.shared.peers);
        peers.get(&host).cloned().unwrap()
    }

    /// Stop both ends' relay paths and then the relay.
    async fn close(self) {
        for end in self.ends {
            end.paths.shutdown(false).await;
        }
        self.relay.close().await;
    }
}

/// Restarted ends relay the saved pair at once, then find the candidate that works and
/// move to it, while the configured endpoint never answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_pair_returns_to_direct_through_a_candidate() {
    let mut pair = Restarted::start(ProofMode::None, Listed::Other).await;
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(40), both).await;
    assert!(both(&pair.ends), "both ends move off the relay");
    for end in &pair.ends {
        assert_eq!(
            lock(&end.moves.0).last(),
            Some(&end.other),
            "to the candidate"
        );
    }
    // M3: a no-proof data plane marks the move proven at once, so a wake keeps it on direct.
    for end in &pair.ends {
        end.paths.network_changed(true);
    }
    pair.idle_until(Duration::from_millis(500), |_| false).await;
    assert!(
        both(&pair.ends),
        "a no-proof direct move must stay proven across a network change"
    );
    pair.close().await;
}

/// J1481: a pair on its relay probes the addresses the peer lists now, without its
/// relay starting again, and moves to a new one that works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_pair_moves_to_an_address_listed_later() {
    let mut pair = Restarted::start(ProofMode::None, Listed::Nobody).await;
    pair.stream(Duration::from_secs(6), |_| false).await;
    assert!(pair.ends.iter().all(|end| !end.direct));
    for (index, end) in pair.ends.iter_mut().enumerate() {
        let mut peer = end.peer.clone();
        peer.candidates = vec![end.other];
        let host = HostId([2 - node(index); 16]);
        end.paths
            .redirect(&mut end.moves, host, &peer)
            .await
            .unwrap();
    }
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(40), both).await;
    assert!(both(&pair.ends), "both ends move to the new address");
    pair.close().await;
}

/// Whether end `index` still holds its peer's direct address in back-off, on the end's own
/// relay-path clock.
fn backed_off(index: usize, end: &Running) -> bool {
    let host = HostId([2 - node(index); 16]);
    let peer = read(&end.paths.shared.peers).get(&host).cloned().unwrap();
    let state = lock(&peer.state);
    state
        .direct
        .as_ref()
        .is_some_and(|direct| direct.is_backed_off(end.other, end.paths.shared.now()))
}

/// J1481 / J1487-1 (P1d): an address that answers probes but completes no handshake is
/// left again at once for the relay and backed off (not retried immediately).
///
/// Each end is watched for 8 s from the moment its own back-off is in place: long enough for
/// probes to win the pair again, were the address not backed off, and well inside the 30 s
/// [`crate::pair_path::DIRECT_BACKOFF_INITIAL`]. Through its watch the end must stay backed off
/// and must not move again, and when the watch ends it must be back on the relay. The ends fail
/// at different times, and on a loaded host one can fail more than 22 s before the other. One
/// fixed 8 s watch after the second failure then outlived the first end's back-off, and that
/// end retried as it should (#798: "the address was tried again during back-off", 2 against 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_without_a_handshake_goes_back_to_the_relay() {
    let mut pair = Restarted::start(ProofMode::Immediate(false), Listed::Other).await;
    // The moves to the candidate; the updater also records the relay's own starts.
    let tried = |end: &Running| {
        lock(&end.moves.0)
            .iter()
            .filter(|to| **to == end.other)
            .count()
    };
    // Per end: its move count when its back-off was first seen, when that was, and whether its
    // watch is done.
    let mut watched: [Option<(usize, Instant, bool)>; 2] = [None, None];
    let started = Instant::now();
    loop {
        let mut finished = true;
        for (index, end) in pair.ends.iter().enumerate() {
            let off = backed_off(index, end);
            match watched[index] {
                None if off && tried(end) > 0 => {
                    watched[index] = Some((tried(end), Instant::now(), false));
                    finished = false;
                }
                None => finished = false,
                Some((moves, since, false)) => {
                    assert_eq!(
                        tried(end),
                        moves,
                        "end {index}: the address was tried again during back-off"
                    );
                    if since.elapsed() < Duration::from_secs(8) {
                        assert!(off, "end {index}: the back-off ended within 8 s");
                        finished = false;
                    } else {
                        // The watch ends here, however late this check runs after a stall:
                        // the end must have reported its return to the relay by now.
                        assert!(!end.direct, "end {index} never returned to the relay");
                        watched[index] = Some((moves, since, true));
                    }
                }
                // Watched for 8 s. Its back-off may end while the other end is still watched,
                // and a retry after that is allowed.
                Some((_, _, true)) => {}
            }
        }
        if finished {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(48),
            "each end moved once, went back and backed off: {watched:?}"
        );
        // One step of the stand-in data stream, which also paces the probes.
        pair.stream(Duration::from_millis(100), |_| false).await;
    }
    for (index, (moves, _, _)) in watched.iter().flatten().enumerate() {
        assert_eq!(
            *moves, 1,
            "end {index} moved more than once before its back-off"
        );
    }
    pair.close().await;
}

/// J1487-1 (P1c): a handshake proof that started before a network change and later
/// returns `false` is stale and ignored: it does not back off the direct address. The
/// unproven move ends with the change itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_proof_after_network_change_is_ignored() {
    let gate = Arc::new((Mutex::new(None), Condvar::new()));
    let mut pair = Restarted::start(ProofMode::Gated(gate.clone()), Listed::Other).await;
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(40), both).await;
    assert!(both(&pair.ends), "both ends moved to direct");
    // A network change occurs while both direct proofs are still waiting.
    for end in &pair.ends {
        end.paths.network_changed(false);
    }
    // Release the old proofs as failed.
    {
        let (state, wake) = &*gate;
        *state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(false);
        wake.notify_all();
    }
    pair.idle_until(Duration::from_secs(5), |ends| {
        ends.iter().all(|end| !end.direct)
    })
    .await;
    // sleep: let the old proof tasks end.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for (index, end) in pair.ends.iter().enumerate() {
        assert!(!end.direct, "an unproven move outlived a network change");
        assert!(
            !lock(&pair.pair(index).state)
                .direct
                .as_ref()
                .unwrap()
                .is_backed_off(end.other, end.paths.shared.now()),
            "a stale proof from before network_changed backed off the address"
        );
    }
    pair.close().await;
}

/// Lets every gated proof end when its test ends, so a failed assertion cannot leave the runtime
/// waiting for a proof's blocking thread.
struct OpenOnDrop(Arc<(Mutex<Option<bool>>, Condvar)>);

impl OpenOnDrop {
    /// End the waiting proofs, and all later ones, with `proven`.
    fn open(&self, proven: bool) {
        let (state, wake) = &*self.0;
        *lock(state) = Some(proven);
        wake.notify_all();
    }
}

impl Drop for OpenOnDrop {
    /// End the proofs that still wait.
    fn drop(&mut self) {
        self.open(false);
    }
}

/// #580 (J1690): two wakes while a move waits for its proof, at an address that has gone
/// silent, leave the pair on its ready relay without any traffic. The old proof stays stale.
/// When the address answers again, one new move runs one new proof, and the path that this
/// proves outlives the next change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wakes_return_an_unproven_move_to_the_ready_relay() {
    let gate = Arc::new((Mutex::new(None), Condvar::new()));
    let opener = OpenOnDrop(gate.clone());
    let tried = |end: &Running| {
        lock(&end.moves.0)
            .iter()
            .filter(|to| **to == end.other)
            .count()
    };
    let mut pair = Restarted::start(ProofMode::Gated(gate), Listed::Other).await;
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(90), both).await;
    assert!(both(&pair.ends), "both ends moved to direct");
    let peers = [pair.pair(0), pair.pair(1)];
    let old_epochs: Vec<_> = peers
        .iter()
        .map(|peer| lock(&peer.state).direct.as_ref().unwrap().epoch())
        .collect();

    // The direct address goes silent, and both ends wake twice.
    for end in &pair.ends {
        end.admission.write().await.set_probe_sources([]);
    }
    for _ in 0..2 {
        for end in &pair.ends {
            end.paths.network_changed(true);
        }
        // sleep: let the replaced relay connections come up between the wakes.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let relayed = |ends: &[Running]| {
        ends.iter().all(|end| !end.direct) && peers.iter().all(|peer| read(&peer.active).is_some())
    };
    pair.idle_until(Duration::from_secs(10), relayed).await;
    assert!(
        relayed(&pair.ends),
        "an unproven move kept the pair off its ready relay"
    );

    // The old proofs end too late, with either result, and change nothing.
    opener.open(false);
    for (peer, epoch) in peers.iter().zip(old_epochs) {
        let token = ProofToken {
            epoch,
            address: lock(&peer.state).direct.as_ref().unwrap().endpoint(),
        };
        for succeeded in [true, false] {
            let outcome = lock(&peer.state).finish_direct_proof(
                token,
                succeeded,
                pair.ends[0].paths.shared.now(),
            );
            assert_eq!(outcome, ProofOutcome::Stale);
        }
    }
    pair.stream(Duration::from_secs(2), |_| false).await;
    assert!(relayed(&pair.ends), "a late proof moved the pair");
    for (end, peer) in pair.ends.iter().zip(&peers) {
        assert_eq!(tried(end), 1, "a silent address was tried again");
        let state = lock(&peer.state);
        let direct = state.direct.as_ref().unwrap();
        assert!(!direct.is_backed_off(end.other, end.paths.shared.now()));
    }

    // The address answers again: one new move with its own proof.
    opener.open(true);
    for end in &pair.ends {
        end.admission.write().await.set_probe_sources([end.other]);
    }
    pair.stream(Duration::from_secs(90), both).await;
    assert!(both(&pair.ends), "both ends moved to direct again");
    // sleep: let the new proofs end.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for end in &pair.ends {
        assert_eq!(tried(end), 2, "one new proof");
        end.paths.network_changed(true);
    }
    pair.idle_until(Duration::from_secs(1), |_| false).await;
    assert!(both(&pair.ends), "a proven path outlives a change");
    pair.close().await;
}

/// J1487-1 (P1c): a handshake proof that finishes `false` after a return to relay is
/// stale and ignored: it does not back off the address, so the pair can move back to
/// direct once the proof mode allows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_proof_after_return_to_relay_is_ignored() {
    let gate = Arc::new((Mutex::new(None), Condvar::new()));
    let mut pair = Restarted::start(ProofMode::Gated(gate.clone()), Listed::Other).await;
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(40), both).await;
    assert!(both(&pair.ends), "both ends moved to direct");
    // Both ends return to relay while the old proofs are still blocked.
    for (index, end) in pair.ends.iter().enumerate() {
        let host = HostId([2 - node(index); 16]);
        end.paths.leave_direct(host).await;
    }
    pair.stream(Duration::from_secs(2), |ends| {
        ends.iter().all(|end| !end.direct)
    })
    .await;
    assert!(pair.ends.iter().all(|end| !end.direct));
    // Release the old proofs as failed: they must be ignored (no back-off recorded).
    {
        let (state, wake) = &*gate;
        *state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(false);
        wake.notify_all();
    }
    // sleep: let the stale proof tasks complete.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for (index, end) in pair.ends.iter().enumerate() {
        let host = HostId([2 - node(index); 16]);
        let shim = read(&end.paths.shared.peers).get(&host).cloned().unwrap();
        let state = lock(&shim.state);
        let direct = state.direct.as_ref().unwrap();
        assert!(
            !direct.is_backed_off(end.other, end.paths.shared.now()),
            "a stale proof after leave_direct backed off the address"
        );
    }
    pair.close().await;
}

/// J1481: a peer that lists an address this node has, as two private networks often
/// do, is not reached there, and the pair stays on its relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_address_of_the_node_itself_stays_on_the_relay() {
    let mut pair = Restarted::start(ProofMode::None, Listed::Own).await;
    pair.stream(Duration::from_secs(12), |_| false).await;
    for end in &pair.ends {
        assert!(
            !end.direct,
            "the pair left the relay for the node's own address"
        );
    }
    pair.close().await;
}

/// An address is the node's own when the host sends to it from that very address and
/// it names the engine's port.
#[test]
fn a_nodes_own_address_is_recognised() {
    let own = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let own = own.local_addr().unwrap();
    assert!(is_own_address(own, own.port()));
    // Another port is another program, and another host is not this one.
    assert!(!is_own_address(own, own.port().wrapping_add(1)));
    let far = SocketAddr::from(([192, 0, 2, 7], own.port()));
    assert!(!is_own_address(far, own.port()));
}

/// One host wake clears direct-address back-off and replaces the relay. A sleep
/// leaves both paths alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_bus_replaces_relay_and_clears_direct_backoff() {
    use infraternal_plugin_api::network_change::{NetworkChangeKind, NetworkChanges};
    let bus = NetworkChanges::new();
    let mut authority = Authority::new();
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        authority.issue(Purpose::Relay("relay.example.org")),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let end = End::start(41).await;
    let (events, mut receiver) = mpsc::channel(64);
    let paths = RelayPaths::start(
        PairSecret::from_private(&[41_u8; 32]).unwrap(),
        end.address.port(),
        vec![RelaySpec {
            lookup_port: None,
            address: Some(relay.local_addr().unwrap()),
            websocket: false,
            name: "relay.example.org".into(),
        }],
        authority.issue(Purpose::Host(HostId([41; 16]))),
        events,
    )
    .unwrap()
    .with_direct_probes(end.probes.clone(), end.answers)
    .with_network_changes(&bus);
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 51820));
    let peer = dataplane::Peer {
        key: PairSecret::from_private(&[42_u8; 32]).unwrap().public(),
        previous_key: None,
        previous_active: false,
        addresses: crate::policy::model::Addresses {
            ipv4: "10.254.0.42".parse().unwrap(),
            ipv6: "fd01::42".parse().unwrap(),
        },
        endpoint: Some(target),
        candidates: Vec::new(),
        ipv4_only: false,
        side_port: false,
    };
    let host = HostId([42; 16]);
    let mut moves = Moves::default();
    let _ = paths
        .relay_with_endpoint(&mut moves, host, &peer)
        .await
        .unwrap();
    // Simulate a failed proof so `target` enters back-off.
    {
        let shim = read(&paths.shared.peers).get(&host).cloned().unwrap();
        let mut state = lock(&shim.state);
        let direct = state.direct.as_mut().unwrap();
        let token = direct.enter_direct();
        let _ = direct.finish_proof(token, false, paths.shared.now());
        assert!(direct.is_backed_off(target, paths.shared.now()));
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap(),
        Some(Event::RelayUp { relay: 0 })
    );
    bus.publish(NetworkChangeKind::Sleep);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), receiver.recv())
            .await
            .is_err()
    );
    assert!(paths.is_direct_backed_off_for_test(host, target));

    bus.publish(NetworkChangeKind::Wake);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap(),
        Some(Event::RelayDown { relay: 0 })
    );
    assert!(!paths.is_direct_backed_off_for_test(host, target));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap(),
        Some(Event::RelayUp { relay: 0 })
    );
    assert_eq!(paths.shared.network.borrow().changes, 1);
    paths.shutdown(false).await;
    relay.close().await;
}

/// P1-3: redirecting a pair that is currently on direct to empty direct addresses
/// (`endpoint = None`, `candidates = []`) leaves direct, clears `PairDirectState`, and settles
/// the pair back onto its relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirect_to_empty_addresses_leaves_direct_and_settles_back_to_relay() {
    let mut pair = Restarted::start(ProofMode::Immediate(true), Listed::Other).await;
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(40), both).await;
    assert!(both(&pair.ends), "both ends move off the relay");

    let host = HostId([2 - node(0); 16]);
    let mut empty_peer = pair.ends[0].peer.clone();
    empty_peer.endpoint = None;
    empty_peer.candidates.clear();
    let end = &mut pair.ends[0];
    end.paths
        .redirect(&mut end.moves, host, &empty_peer)
        .await
        .unwrap();

    let shim = read(&end.paths.shared.peers).get(&host).cloned().unwrap();
    assert!(
        lock(&shim.state).direct.is_none(),
        "stale PairDirectState must be cleared on empty redirect"
    );
    assert!(
        read(&shim.active).is_some(),
        "pair must settle back onto its relay when all direct addresses are removed"
    );
    pair.close().await;
}

/// A delayed failure from before an empty redirect cannot undo a newer move,
/// even when both moves chose the same address.
#[test]
fn empty_redirect_keeps_the_peers_proof_epoch() {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 51820));
    let mut state = PeerState::new(1).with_direct(target, false);
    let first = state.direct.as_mut().unwrap().enter_direct();
    assert!(state.readdress(&[]));
    assert!(state.direct.is_none());
    assert!(!state.readdress(&[target]));
    let second = state.direct.as_mut().unwrap().enter_direct();
    assert_eq!(
        state.finish_direct_proof(first, false, Duration::ZERO),
        ProofOutcome::Stale
    );
    assert!(state.on_direct());
    assert_eq!(
        state.finish_direct_proof(second, true, Duration::ZERO),
        ProofOutcome::Proven
    );
}

/// P1-3: redirecting a relayed pair to empty direct addresses clears `PairDirectState` so the
/// removed address is never probed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirect_to_empty_addresses_clears_stale_direct_state_while_relayed() {
    let mut pair = Restarted::start(ProofMode::Immediate(false), Listed::Other).await;
    let host = HostId([2 - node(0); 16]);
    let mut empty_peer = pair.ends[0].peer.clone();
    empty_peer.endpoint = None;
    empty_peer.candidates.clear();
    let end = &mut pair.ends[0];
    end.paths
        .redirect(&mut end.moves, host, &empty_peer)
        .await
        .unwrap();

    {
        let shim = read(&end.paths.shared.peers).get(&host).cloned().unwrap();
        let state = lock(&shim.state);
        assert!(state.direct.is_none());
        assert_eq!(
            state.probe_targets(end.paths.shared.now()),
            Vec::<SocketAddr>::new()
        );
    }
    pair.close().await;
}

/// P2-7: when `use_direct()` returns `Err` during `publish`, the pair leaves direct, enters
/// back-off, and settles back onto its relay instead of stalling in `on = true, active = None`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_move_error_leaves_direct_and_settles_back_to_relay() {
    let mut pair = Restarted::start(ProofMode::Error, Listed::Other).await;
    let tried = |end: &Running| {
        lock(&end.moves.0)
            .iter()
            .filter(|to| **to == end.other)
            .count()
    };
    let settled = |ends: &[Running]| {
        ends.iter().enumerate().all(|(index, end)| {
            if tried(end) == 0 {
                return false;
            }
            let host = HostId([2 - node(index); 16]);
            let Some(shim) = read(&end.paths.shared.peers).get(&host).cloned() else {
                return false;
            };
            let on_relay = read(&shim.active).is_some();
            let backed_off = lock(&shim.state).direct.as_ref().is_some_and(|direct| {
                !direct.on_direct() && direct.is_backed_off(end.other, end.paths.shared.now())
            });
            on_relay && backed_off
        })
    };
    pair.stream(Duration::from_secs(40), settled).await;
    assert!(
        settled(&pair.ends),
        "each end must leave direct, enter back-off, and settle back onto relay after use_direct() Err"
    );
    pair.close().await;
}

/// Leaving direct when no relay link is up must still abort the running proof task so the
/// engine stops handshaking the abandoned address at once (#580, J1707 P2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_direct_without_a_relay_link_ends_the_running_proof() {
    let gate = Arc::new((Mutex::new(None), Condvar::new()));
    let _opener = OpenOnDrop(gate.clone());
    let mut pair = Restarted::start(ProofMode::Gated(gate), Listed::Other).await;
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(40), both).await;
    assert!(both(&pair.ends), "both ends moved to direct");

    let peer0 = pair.pair(0);
    let peer1 = pair.pair(1);
    let host0 = HostId([2; 16]);
    // Clear all relay links on both ends so `settle` sees `changed == false`.
    for peer in [&peer0, &peer1] {
        let mut state = lock(&peer.state);
        state.links.fill(None);
        state.active = None;
        assert!(lock(&peer.proof).is_some(), "proof task must be running");
    }

    // Case 1: `leave_direct` with no relay link up ends the proof.
    pair.ends[0].paths.leave_direct(host0).await;
    assert!(
        lock(&peer0.proof).is_none(),
        "leave_direct without a relay link left the proof running"
    );

    // Case 2: `network_changed` ending a provisional move with no relay link up ends the proof.
    pair.ends[1].paths.network_changed(true);
    assert!(
        lock(&peer1.proof).is_none(),
        "network_changed without a relay link left the proof running"
    );
    pair.close().await;
}

/// Leaving direct through `redirect` (removing the active address) when no relay link is up
/// must still abort the running proof task (#580, J1716 variant 9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_leaving_direct_without_a_relay_link_ends_the_running_proof() {
    let gate = Arc::new((Mutex::new(None), Condvar::new()));
    let _opener = OpenOnDrop(gate.clone());
    let mut pair = Restarted::start(ProofMode::Gated(gate), Listed::Other).await;
    let both = |ends: &[Running]| ends.iter().all(|end| end.direct);
    pair.stream(Duration::from_secs(40), both).await;
    assert!(both(&pair.ends), "both ends moved to direct");

    let peer0 = pair.pair(0);
    let host0 = HostId([2; 16]);
    {
        let mut state = lock(&peer0.state);
        state.links.fill(None);
        state.active = None;
        assert!(lock(&peer0.proof).is_some(), "proof task must be running");
    }

    let mut replacement = pair.ends[0].peer.clone();
    replacement.endpoint = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)));
    replacement.candidates.clear();
    let mut moves = pair.ends[0].moves.clone();
    pair.ends[0]
        .paths
        .redirect(&mut moves, host0, &replacement)
        .await
        .unwrap();
    assert!(
        lock(&peer0.proof).is_none(),
        "redirect without a relay link left the proof running"
    );
    pair.close().await;
}

/// A superseded proof (`None`) leaves direct and settles back to relay without backing off
/// the direct address (#580, J1716).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_superseded_proof_returns_to_relay_without_backoff() {
    let mut pair = Restarted::start(ProofMode::Superseded, Listed::Other).await;
    let tried = |end: &Running| {
        lock(&end.moves.0)
            .iter()
            .filter(|to| **to == end.other)
            .count()
    };
    let settled = |ends: &[Running]| ends.iter().all(|end| tried(end) > 0 && !end.direct);
    pair.stream(Duration::from_secs(40), settled).await;
    assert!(settled(&pair.ends), "both ends returned to relay");
    for (index, end) in pair.ends.iter().enumerate() {
        assert!(
            !lock(&pair.pair(index).state)
                .direct
                .as_ref()
                .unwrap()
                .is_backed_off(end.other, end.paths.shared.now()),
            "a superseded proof must not back off the address"
        );
    }
    pair.close().await;
}
