//! The worker's recovery round after a network change, with real handshake packets on
//! loopback (#580).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::relay_tests::{TestHost, UNDERLAY, key, start_runtime_as, test_config};
use super::{RuntimeState, WorkerCommand, run_worker};
use crate::{
    dataplane::{Config, Peer, PeerNetworks, PeerPolicy},
    peer_stats::CounterMap,
    policy::{
        model::{Addresses, NodeId},
        rules::TrafficPolicy,
    },
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc as sync,
    },
    time::{Duration, SystemTime},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc::{self, UnboundedSender},
    time::timeout,
};

/// A peer with the key made from `byte`, reached at `endpoint`.
fn peer(byte: u8, endpoint: SocketAddr) -> Peer {
    Peer {
        key: key(byte),
        previous_key: None,
        previous_active: false,
        addresses: Addresses {
            ipv4: Ipv4Addr::new(10, 254, 0, byte),
            ipv6: format!("fd01::{byte}").parse().unwrap(),
        },
        endpoint: Some(endpoint),
        candidates: Vec::new(),
        ipv4_only: false,
        side_port: false,
    }
}

/// Start a worker on `state` whose underlay changes each time the returned sender sends.
fn listening(
    state: RuntimeState<TestHost>,
) -> (
    impl std::future::Future<Output = ()>,
    UnboundedSender<()>,
    UnboundedSender<WorkerCommand>,
) {
    let (changed, listener) = mpsc::unbounded_channel();
    let (commands, receiver) = mpsc::unbounded_channel();
    let worker = async move {
        // The worker takes its listener before its first await.
        UNDERLAY.with(|queue| queue.borrow_mut().push_back(listener));
        run_worker(receiver, state).await;
    };
    (worker, changed, commands)
}

/// Whether a handshake initiation (message type 1, 148 bytes) arrives within `limit`.
async fn initiation_within(socket: &UdpSocket, limit: Duration) -> bool {
    let mut packet = [0; 2048];
    timeout(limit, async {
        loop {
            let length = socket.recv(&mut packet).await.unwrap();
            if length == 148 && packet[0] == 1 {
                return;
            }
        }
    })
    .await
    .is_ok()
}

/// Read what the device sends as it starts, until the socket has been quiet for a moment.
async fn drain(socket: &UdpSocket) {
    while initiation_within(socket, Duration::from_millis(300)).await {}
}

/// After a network change, every configured peer hears a new handshake at once, long before
/// the engine's own 5 s retry. The listener's first report, its own start, starts nothing.
#[tokio::test]
async fn a_network_change_starts_a_handshake_with_every_peer_at_once() {
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut config = test_config(peer(7, first.local_addr().unwrap()), 1, None);
    config.peers.insert(
        NodeId(3),
        PeerPolicy {
            peer: peer(8, second.local_addr().unwrap()),
            inbound: TrafficPolicy::All,
            outbound: TrafficPolicy::All,
            access_ssh: None,
            networks: PeerNetworks::default(),
        },
    );
    let (worker, changed, commands) = listening(start_runtime_as(99, config).await);

    let script = async move {
        tokio::join!(drain(&first), drain(&second));
        let (reply, rounds) = sync::sync_channel(1);
        commands.send(WorkerCommand::Recoveries { reply }).unwrap();
        changed.send(()).unwrap();
        assert!(
            !initiation_within(&first, Duration::from_millis(600)).await,
            "the listener's start is not a change"
        );
        let rounds = rounds.try_recv().unwrap();

        changed.send(()).unwrap();
        let limit = Duration::from_secs(1);
        let heard = tokio::join!(
            initiation_within(&first, limit),
            initiation_within(&second, limit)
        );

        assert_eq!(heard, (true, true));
        assert_eq!(rounds.borrow().number, 1);
        drop(commands);
    };
    tokio::join!(worker, script);
}

/// The time of the latest handshake the worker reports for `byte`'s peer.
async fn handshake_with(commands: &UnboundedSender<WorkerCommand>, byte: u8) -> Duration {
    let (reply, counters) = sync::sync_channel::<CounterMap>(1);
    commands.send(WorkerCommand::Counters(reply)).unwrap();
    loop {
        if let Ok(counters) = counters.try_recv() {
            return counters.get(&key(byte)).map_or(Duration::ZERO, |counters| {
                Duration::new(counters.handshake_secs, counters.handshake_nanos)
            });
        }
        // sleep: let the worker, in this same task, answer.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// A one-peer configuration for the node `node`, with its peer at `endpoint`.
fn pair_config(byte: u8, endpoint: SocketAddr) -> Config {
    test_config(peer(byte, endpoint), 1, None)
}

/// Two hosts that wake together both start a handshake at once; both get a new session
/// within a second, without waiting for a retry.
#[tokio::test]
async fn two_hosts_that_wake_together_have_a_new_session_at_once() {
    // Each node must know the other's port before it starts.
    let reserve = || {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.local_addr())
            .unwrap()
    };
    let silent = reserve();
    let first = start_runtime_as(99, pair_config(7, silent)).await;
    let first_address = SocketAddr::from((Ipv4Addr::LOCALHOST, first.port));
    let second = start_runtime_as(7, pair_config(99, first_address)).await;
    let (first, first_changed, first_commands) = listening(first);
    let (second, second_changed, second_commands) = listening(second);

    let script = async move {
        // The second node's own first handshake establishes the pair.
        let started = std::time::Instant::now();
        while handshake_with(&first_commands, 7).await == Duration::ZERO {
            assert!(started.elapsed() < Duration::from_secs(10));
            // sleep: wait for the first session.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        first_changed.send(()).unwrap();
        second_changed.send(()).unwrap();
        // sleep: handshakes closer together than WireGuard's replay protection allows are dropped.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let woke = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();

        first_changed.send(()).unwrap();
        second_changed.send(()).unwrap();

        let sent = std::time::Instant::now();
        while handshake_with(&first_commands, 7).await < woke
            || handshake_with(&second_commands, 99).await < woke
        {
            assert!(
                sent.elapsed() < Duration::from_secs(1),
                "no new session on both hosts within a second"
            );
            // sleep: wait for both sessions.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop((first_commands, second_commands));
    };
    tokio::join!(first, second, script);
}

/// A later round of the same episode leaves a peer that answered the first round alone,
/// and does not ask a peer that never answered again.
#[tokio::test]
async fn a_later_round_sends_only_to_silent_peers() {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let reserve = || {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.local_addr())
            .unwrap()
    };
    let nowhere = reserve();
    let mut config = pair_config(7, nowhere);
    config.peers.insert(
        NodeId(3),
        PeerPolicy {
            peer: peer(8, silent.local_addr().unwrap()),
            inbound: TrafficPolicy::All,
            outbound: TrafficPolicy::All,
            access_ssh: None,
            networks: PeerNetworks::default(),
        },
    );
    let first = start_runtime_as(99, config).await;
    let first_address = SocketAddr::from((Ipv4Addr::LOCALHOST, first.port));
    let second = start_runtime_as(7, pair_config(99, first_address)).await;
    let (first, changed, commands) = listening(first);
    let (second, _second_changed, second_commands) = listening(second);

    let script = async move {
        let started = std::time::Instant::now();
        while handshake_with(&commands, 7).await == Duration::ZERO {
            assert!(started.elapsed() < Duration::from_secs(10));
            // sleep: wait for the first session.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let initial = handshake_with(&commands, 7).await;
        drain(&silent).await;
        changed.send(()).unwrap();
        changed.send(()).unwrap();
        // sleep: the first round's handshake with the answering peer completes.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let answered = handshake_with(&commands, 7).await;
        assert!(answered > initial, "the first round sends to every peer");
        drain(&silent).await;

        changed.send(()).unwrap();

        assert!(!initiation_within(&silent, Duration::from_secs(1)).await);
        // The reported time is an age subtracted from now, so it wavers by microseconds.
        let latest = handshake_with(&commands, 7).await;
        assert!(
            latest.abs_diff(answered) < Duration::from_millis(50),
            "{latest:?}"
        );
        drop((commands, second_commands));
    };
    tokio::join!(first, second, script);
}

/// The worker's recovery report.
async fn recovery_report(commands: &UnboundedSender<WorkerCommand>) -> crate::recovery::Report {
    let (reply, report) = sync::sync_channel(1);
    commands.send(WorkerCommand::RecoveryReport(reply)).unwrap();
    loop {
        if let Ok(report) = report.try_recv() {
            return report;
        }
        // sleep: let the worker, in this same task, answer.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// A second change five seconds after the first, as when a network drops again: the peer
/// that answered the first one is asked again at once, so it learns where this node is
/// now, and the change gets its measured time.
#[tokio::test]
async fn a_second_change_asks_an_answered_peer_again() {
    let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|socket| socket.local_addr())
        .unwrap();
    let first = start_runtime_as(99, pair_config(7, silent)).await;
    let first_address = SocketAddr::from((Ipv4Addr::LOCALHOST, first.port));
    let second = start_runtime_as(7, pair_config(99, first_address)).await;
    let (first, changed, commands) = listening(first);
    let (second, _second_changed, second_commands) = listening(second);
    let unix = || {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
    };

    let script = async move {
        let started = std::time::Instant::now();
        while handshake_with(&commands, 7).await == Duration::ZERO {
            assert!(started.elapsed() < Duration::from_secs(10));
            // sleep: wait for the first session.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        changed.send(()).unwrap();
        changed.send(()).unwrap();
        // sleep: the first change's handshake completes, and then five seconds pass.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let answered = handshake_with(&commands, 7).await;
        let again = unix();

        changed.send(()).unwrap();

        let sent = std::time::Instant::now();
        loop {
            let latest = handshake_with(&commands, 7).await;
            let measured = recovery_report(&commands).await.network_change;
            let timed = measured.is_some_and(|measured| {
                measured.at >= again.as_secs() && measured.first_peer_ms.is_some()
            });
            if latest > answered + Duration::from_secs(1) && timed {
                break;
            }
            assert!(
                sent.elapsed() < Duration::from_secs(1),
                "no new handshake and time: {latest:?} after {answered:?}, {measured:?}"
            );
            // sleep: wait for the answer.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop((commands, second_commands));
    };
    tokio::join!(first, second, script);
}

/// The cost of a network that never settles with every peer answering, at 1,000 and
/// 4,096 peers: handshakes per second and CPU, after the first round has passed. Each
/// peer is one real handshake responder on its own loopback port, so the process needs
/// that many open files (`ulimit -n`).
#[tokio::test(flavor = "current_thread")]
#[ignore = "measurement for D393; run alone in a release build"]
async fn bench_recovery_churn() {
    use gotatun::{
        noise::{Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
        packet::{Packet, WgKind},
        x25519::{PublicKey as Public, StaticSecret},
    };
    use std::sync::atomic::AtomicU64;
    for count in [1_000_u32, 4_096] {
        let unused = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let mut config = pair_config(7, unused);
        config.peers.clear();
        // The identity `start_runtime_as(99, …)` gives the node.
        let node_public = Public::from(key(99).0);
        let asked = Arc::new(AtomicU64::new(0));
        let spent = Arc::new(AtomicU64::new(0));
        let mut responders = Vec::new();
        for index in 1..=count {
            let bytes = index.to_be_bytes();
            let mut secret = [9; 32];
            secret[..4].copy_from_slice(&bytes);
            let secret = StaticSecret::from(secret);
            let public = Public::from(&secret);
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut peer = peer(7, socket.local_addr().unwrap());
            peer.key = crate::policy::model::PublicKey(*public.as_bytes());
            peer.addresses.ipv4 = Ipv4Addr::new(10, 200, bytes[2], bytes[3]);
            peer.addresses.ipv6 = format!("fd02::{index:x}").parse().unwrap();
            config.peers.insert(
                NodeId(u64::from(index)),
                PeerPolicy {
                    peer,
                    inbound: TrafficPolicy::All,
                    outbound: TrafficPolicy::All,
                    access_ssh: None,
                    networks: PeerNetworks::default(),
                },
            );
            let mut tunn = Tunn::new(
                secret,
                node_public,
                None,
                None,
                IndexTable::from_os_rng(),
                Arc::new(RateLimiter::new(&public, u64::MAX)),
            );
            let (asked, spent) = (asked.clone(), spent.clone());
            responders.push(tokio::spawn(async move {
                let mut buffer = [0; 2048];
                loop {
                    let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
                    let began = std::time::Instant::now();
                    let Ok(packet) = Packet::copy_from(&buffer[..length]).try_into_wg() else {
                        continue;
                    };
                    let initiation = matches!(packet, WgKind::HandshakeInit(_));
                    let answer = tunn.handle_incoming_packet(packet);
                    let spent_here = u64::try_from(began.elapsed().as_nanos()).unwrap();
                    spent.fetch_add(spent_here, Ordering::Relaxed);
                    if let TunnResult::WriteToNetwork(WgKind::HandshakeResp(response)) = answer {
                        asked.fetch_add(u64::from(initiation), Ordering::Relaxed);
                        socket
                            .send_to(response.into_bytes().as_ref(), from)
                            .await
                            .unwrap();
                    }
                }
            }));
        }
        let (worker, changed, commands) = listening(start_runtime_as(99, config).await);
        let script = async move {
            // sleep: the start's own handshakes finish.
            tokio::time::sleep(Duration::from_secs(10)).await;
            println!(
                "recovery churn: {count} peers, {} answered at start",
                asked.load(Ordering::Relaxed)
            );
            changed.send(()).unwrap();
            let churn = async {
                loop {
                    changed.send(()).unwrap();
                    // sleep: a network that changes four times a second.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            };
            let measure = async {
                // sleep: past the first round of the episode and the burst.
                tokio::time::sleep(Duration::from_secs(8)).await;
                let (before, answered) = (cpu_time(), asked.load(Ordering::Relaxed));
                let responder = spent.load(Ordering::Relaxed);
                // sleep: the measured window.
                tokio::time::sleep(Duration::from_secs(40)).await;
                let handshakes = asked.load(Ordering::Relaxed) - answered;
                let responders = Duration::from_nanos(spent.load(Ordering::Relaxed) - responder);
                println!(
                    "recovery churn: {count} answering peers, {handshakes} handshakes in 40 s \
                     ({} per second), process CPU {:?}, of it the test's responders {responders:?}",
                    handshakes / 40,
                    cpu_time().saturating_sub(before),
                );
            };
            tokio::select! {
                () = churn => {}
                () = measure => {}
            }
            drop(commands);
        };
        tokio::join!(worker, script);
        for responder in responders {
            responder.abort();
        }
    }
}

/// A hop between two nodes that can stop carrying what the first one sends, as a relay
/// connection that does not carry again yet after a link returns.
struct Hop {
    /// Where both nodes send.
    address: SocketAddr,
    /// Whether the first node's datagrams are carried.
    carries: Arc<AtomicBool>,
    /// The first node's address, once it is known.
    first: Arc<OnceLock<SocketAddr>>,
}

impl Hop {
    /// A hop in front of two nodes; the second one's address is not needed before it
    /// first sends.
    async fn start() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let carries = Arc::new(AtomicBool::new(true));
        let first: Arc<OnceLock<SocketAddr>> = Arc::default();
        let (open, known) = (carries.clone(), first.clone());
        tokio::spawn(async move {
            let mut packet = [0; 2048];
            let mut second = None;
            loop {
                let (length, from) = socket.recv_from(&mut packet).await.unwrap();
                let Some(first) = known.get().copied() else {
                    continue;
                };
                let to = if from == first {
                    if !open.load(Ordering::Relaxed) {
                        continue;
                    }
                    second
                } else {
                    second = Some(from);
                    Some(first)
                };
                if let Some(to) = to {
                    let _ = socket.send_to(&packet[..length], to).await;
                }
            }
        });
        Self {
            address,
            carries,
            first,
        }
    }
}

/// On a direct path the first question after a link returns can be lost; the next
/// notice of the change, a moment later, asks again, so the new session comes within a
/// second and not with the engine's 5 s retry (#580). A relayed pair does not depend on
/// this: its relay paths start the handshake when the relay carries again (#704).
#[tokio::test]
async fn a_question_lost_before_the_path_carries_is_asked_again_by_the_next_notice() {
    let hop = Hop::start().await;
    let first = start_runtime_as(99, pair_config(7, hop.address)).await;
    let first_address = SocketAddr::from((Ipv4Addr::LOCALHOST, first.port));
    hop.first.set(first_address).unwrap();
    let second = start_runtime_as(7, pair_config(99, hop.address)).await;
    let (first, changed, commands) = listening(first);
    let (second, _second_changed, second_commands) = listening(second);
    let unix = || {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
    };

    let script = async move {
        let started = std::time::Instant::now();
        while handshake_with(&commands, 7).await == Duration::ZERO {
            assert!(started.elapsed() < Duration::from_secs(10));
            // sleep: wait for the first session.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        changed.send(()).unwrap();
        changed.send(()).unwrap();
        // sleep: the first round's answer stops counting as recent.
        tokio::time::sleep(Duration::from_millis(3_500)).await;
        hop.carries.store(false, Ordering::Relaxed);
        let lost = unix();
        changed.send(()).unwrap();
        // sleep: the path carries again a moment before the next notice.
        tokio::time::sleep(Duration::from_millis(350)).await;
        hop.carries.store(true, Ordering::Relaxed);
        changed.send(()).unwrap();

        let sent = std::time::Instant::now();
        while handshake_with(&commands, 7).await < lost {
            assert!(
                sent.elapsed() < Duration::from_millis(700),
                "the lost question was not asked again"
            );
            // sleep: wait for the answer.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop((commands, second_commands));
    };
    tokio::join!(first, second, script);
}

/// CPU time this process has used, as `ps` reports it.
fn cpu_time() -> Duration {
    let output = std::process::Command::new("/bin/ps")
        .args(["-o", "time=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let seconds = text.trim().split(':').fold(0.0, |total, part| {
        total * 60.0 + part.parse::<f64>().unwrap()
    });
    Duration::from_secs_f64(seconds)
}

/// D393: one recovery round at 1,000 and 4,096 peers, none answering: how long until the
/// last initiation left, how many left, and the CPU the process used in that second.
#[tokio::test]
#[ignore = "measurement for D393; run alone in a release build"]
async fn bench_recovery_round() {
    for count in [1_000_u32, 4_096] {
        let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = sink.local_addr().unwrap();
        let mut config = pair_config(7, endpoint);
        config.peers.clear();
        for index in 1..=count {
            let bytes = index.to_be_bytes();
            let mut secret = [9; 32];
            secret[..4].copy_from_slice(&bytes);
            let mut peer = peer(7, endpoint);
            peer.key = crate::policy::model::PublicKey(
                *gotatun::x25519::PublicKey::from(&gotatun::x25519::StaticSecret::from(secret))
                    .as_bytes(),
            );
            peer.addresses.ipv4 = Ipv4Addr::new(10, 200, bytes[2], bytes[3]);
            peer.addresses.ipv6 = format!("fd02::{index:x}").parse().unwrap();
            config.peers.insert(
                NodeId(u64::from(index)),
                PeerPolicy {
                    peer,
                    inbound: TrafficPolicy::All,
                    outbound: TrafficPolicy::All,
                    access_ssh: None,
                    networks: PeerNetworks::default(),
                },
            );
        }
        let (worker, changed, commands) = listening(start_runtime_as(99, config).await);
        let script = async move {
            drain(&sink).await;
            changed.send(()).unwrap();
            drain(&sink).await;
            let before = cpu_time();
            let began = std::time::Instant::now();
            changed.send(()).unwrap();
            let mut sent = 0_u32;
            let mut last = Duration::ZERO;
            while sent < count && initiation_within(&sink, Duration::from_secs(1)).await {
                sent += 1;
                last = began.elapsed();
            }
            // sleep: the second the CPU time covers.
            tokio::time::sleep(Duration::from_secs(1).saturating_sub(began.elapsed())).await;
            println!(
                "recovery round: {count} peers, {sent} initiations received, last after {last:?}, \
                 process CPU {:?} in {:?}",
                cpu_time().saturating_sub(before),
                began.elapsed()
            );
            // An episode of eight changes 250 ms apart, as a wake sends them.
            // sleep: past the quiet spell, so these rounds are a new episode.
            tokio::time::sleep(Duration::from_secs(11)).await;
            drain(&sink).await;
            let mut sent = 0_u32;
            let began = std::time::Instant::now();
            let wake_notices = async {
                for _ in 0..8 {
                    changed.send(()).unwrap();
                    // sleep: the spacing of a wake's notifications.
                    tokio::time::sleep(Duration::from_millis(260)).await;
                }
            };
            let tally = async {
                while began.elapsed() < Duration::from_secs(4) {
                    if initiation_within(&sink, Duration::from_millis(200)).await {
                        sent += 1;
                    }
                }
            };
            tokio::join!(wake_notices, tally);
            println!("recovery episode: {count} silent peers, {sent} initiations in 4 s");
            drop(commands);
        };
        tokio::join!(worker, script);
    }
}
