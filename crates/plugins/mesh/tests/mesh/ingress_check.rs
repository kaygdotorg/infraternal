//! Namespace proof of the outside reachability check (#705, J1856).
//!
//! Three network namespaces model the case the check exists for:
//!
//! ```text
//!   source (198.18.2.2) ── provider router with its own firewall ── target (198.18.1.2)
//! ```
//!
//! The target runs the real receive guard on its mesh port (UDP 10254) and a TLS responder on
//! TCP 443. The source runs the real probe code. The coordinator's real checker drives both
//! through fake control channels. With the provider's firewall open, both listeners are
//! reachable; once the provider drops them, a reconnect checks again and both are blocked, which
//! is what the Inbox shows. The target's own host never drops anything, so the failure is the
//! "reachable on this machine, blocked before it" case.
//!
//! The addresses are a benchmark range inside namespaces that have no route to any uplink, as the
//! network hygiene rule requires; the probe code accepts them only after
//! `allow_fixture_addresses`.
#![cfg(all(target_os = "linux", feature = "server", feature = "test-support"))]
#![expect(
    clippy::expect_used,
    reason = "fixture failures need the exact stage that failed"
)]

use infraternal_mesh_node::{
    candidates::NodeCandidates,
    handshake_admission::{PeerAdmission, PeerAdmissionUdpReceiver},
    ingress_probe::{self, EXPECT_ACTION, ExpectRequest, PROBE_ACTION, ProbeRequest},
};
use infraternal_plugin_api::{PluginOperation, node_channel::NodeChannel};
use infraternal_plugin_mesh::{
    ingress_check::{Facts, IngressChecks, Listener, Status},
    policy::model::NodeId,
};
use std::{
    fs::File,
    io::{Read as _, Write as _},
    net::{IpAddr, SocketAddr},
    path::Path,
    process::Command,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

/// The target's address behind the provider router.
const TARGET: [u8; 4] = [198, 18, 1, 2];
/// The source's address on the outside link.
const SOURCE: [u8; 4] = [198, 18, 2, 2];

/// Own only the namespaces this test created, and remove them even on assertion failure.
struct Namespaces(Vec<&'static str>);

impl Drop for Namespaces {
    /// Remove only the names this test made.
    fn drop(&mut self) {
        for name in &self.0 {
            let _ = Command::new("ip").args(["netns", "del", name]).status();
        }
    }
}

/// Run one `ip` command and fail with its diagnostic if it is refused.
fn ip(arguments: &[&str]) {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .expect("iproute2");
    assert!(
        output.status.success(),
        "ip {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Enter one test namespace on the calling thread. Threads it starts later inherit it.
fn enter(namespace: &str) {
    let handle = File::open(Path::new("/run/netns").join(namespace)).expect("namespace handle");
    nix::sched::setns(&handle, nix::sched::CloneFlags::CLONE_NEWNET).expect("enter namespace");
}

/// Run `work` on a new thread inside `namespace` and return its result.
fn inside<T: Send + 'static>(
    namespace: &'static str,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    std::thread::spawn(move || {
        enter(namespace);
        work()
    })
    .join()
    .expect("namespace thread")
}

/// Build source ── router ── target, with forwarding on in the router.
fn topology() -> Namespaces {
    let names = Namespaces(vec!["j1856-target", "j1856-router", "j1856-source"]);
    std::fs::create_dir_all("/run/netns").expect("namespace directory");
    for name in &names.0 {
        ip(&["netns", "add", name]);
        ip(&["-n", name, "link", "set", "lo", "up"]);
    }
    for (left, right, left_name, right_name, left_ip, right_ip) in [
        (
            "j1856-t0",
            "j1856-r0",
            "j1856-target",
            "j1856-router",
            "198.18.1.2/24",
            "198.18.1.1/24",
        ),
        (
            "j1856-s0",
            "j1856-r1",
            "j1856-source",
            "j1856-router",
            "198.18.2.2/24",
            "198.18.2.1/24",
        ),
    ] {
        ip(&["link", "add", left, "type", "veth", "peer", "name", right]);
        ip(&["link", "set", left, "netns", left_name]);
        ip(&["link", "set", right, "netns", right_name]);
        ip(&["-n", left_name, "address", "add", left_ip, "dev", left]);
        ip(&["-n", right_name, "address", "add", right_ip, "dev", right]);
        ip(&["-n", left_name, "link", "set", left, "up"]);
        ip(&["-n", right_name, "link", "set", right, "up"]);
    }
    ip(&[
        "-n",
        "j1856-target",
        "route",
        "add",
        "default",
        "via",
        "198.18.1.1",
    ]);
    ip(&[
        "-n",
        "j1856-source",
        "route",
        "add",
        "default",
        "via",
        "198.18.2.1",
    ]);
    inside("j1856-router", || {
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("router forwarding");
    });
    names
}

/// Install the provider's firewall in the router: drop the target's TCP 443 and UDP 10254.
fn provider_drops_the_listeners() {
    inside("j1856-router", || {
        // The host's fixed nft path, as the product's own firewall finds it; the dev shell's
        // PATH does not carry nft.
        let nft = infraternal_plugin_mesh::host_firewall::nft_candidates()
            .iter()
            .find(|candidate| Path::new(candidate).is_file())
            .expect("a fixed-path nft executable");
        let mut child = Command::new(nft)
            .arg("-f")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("nft");
        child
            .stdin
            .take()
            .expect("nft input")
            .write_all(
                concat!(
                    "table inet j1856_provider {\n",
                    "  chain forward {\n",
                    "    type filter hook forward priority 0; policy accept;\n",
                    "    ip daddr 198.18.1.2 tcp dport 443 drop\n",
                    "    ip daddr 198.18.1.2 udp dport 10254 drop\n",
                    "  }\n",
                    "}\n",
                )
                .as_bytes(),
            )
            .expect("nft rules");
        assert!(
            child.wait().expect("nft exit").success(),
            "nft refused the rules"
        );
    });
}

/// Start the target's listeners: the real receive guard on UDP 10254 and a TLS responder on
/// TCP 443 that answers every connection with a TLS alert record.
fn start_target_listeners() {
    std::thread::spawn(|| {
        enter("j1856-target");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("target runtime");
        runtime.block_on(async {
            use gotatun::{
                packet::PacketBufPool,
                udp::{
                    UdpRecv, UdpTransportFactory, UdpTransportFactoryParams,
                    socket::UdpSocketFactory,
                },
                x25519::StaticSecret,
            };
            let params = UdpTransportFactoryParams {
                addr: Some(IpAddr::from(TARGET)),
                port: 10254,
                fwmark: None,
            };
            let (_send, receive) = UdpSocketFactory::default()
                .bind(&params)
                .await
                .expect("bind the mesh port");
            let admission = Arc::new(tokio::sync::RwLock::new(PeerAdmission::new(
                StaticSecret::from([0x42; 32]),
            )));
            let mut receiver = PeerAdmissionUdpReceiver::new(receive, admission);
            let mut pool = PacketBufPool::new(8);
            // Token frames never come out of `recv_from`: the guard reports and drops them.
            loop {
                let _ = receiver.recv_from(&mut pool).await;
            }
        });
    });
    let (ready, bound) = mpsc::channel();
    std::thread::spawn(move || {
        enter("j1856-target");
        let listener =
            std::net::TcpListener::bind(SocketAddr::from((TARGET, 443))).expect("bind 443");
        ready.send(()).expect("ready");
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut hello = [0u8; 512];
            let _ = stream.read(&mut hello);
            // A TLS alert record: what a TLS server sends to a hello it will not continue.
            let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        }
    });
    bound.recv().expect("TLS responder bound");
    let started = Instant::now();
    while !ingress_probe::expectations().supported() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "receive guard never started"
        );
        // sleep: waits for the guard thread to bind and attach.
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A request to the source thread and where its answer goes.
type Job = (Vec<u8>, tokio::sync::oneshot::Sender<Vec<u8>>);

/// The fake control channel of one fixture node. The source's calls run on a thread inside the
/// source namespace, so its probes leave from there; the target's calls touch only the
/// process's token table, which the target's guard fills.
struct Channel {
    /// Whether this is the server's own node (the target).
    server: bool,
    /// For the source: the queue to its worker thread in the source namespace.
    source: Option<Mutex<mpsc::Sender<Job>>>,
    /// The change source the trait requires; never fired.
    changes: tokio::sync::watch::Sender<()>,
}

impl Channel {
    /// The target node's channel (the server's own node).
    fn target() -> Arc<dyn NodeChannel> {
        Arc::new(Self {
            server: true,
            source: None,
            changes: tokio::sync::watch::Sender::new(()),
        })
    }

    /// The source node's channel, with its worker thread in the source namespace.
    fn source() -> Arc<dyn NodeChannel> {
        let (jobs, incoming) = mpsc::channel::<Job>();
        std::thread::spawn(move || {
            enter("j1856-source");
            for (input, reply) in incoming {
                let request: ProbeRequest = serde_json::from_slice(&input).expect("probe request");
                let answer = ingress_probe::probes().answer(request);
                let _ = reply.send(serde_json::to_vec(&answer).expect("probe reply"));
            }
        });
        Arc::new(Self {
            server: false,
            source: Some(Mutex::new(jobs)),
            changes: tokio::sync::watch::Sender::new(()),
        })
    }
}

impl NodeChannel for Channel {
    fn id(&self) -> &'static str {
        "fixture"
    }
    fn observed_ip(&self) -> IpAddr {
        std::net::Ipv4Addr::LOCALHOST.into()
    }
    fn is_relay_host(&self) -> bool {
        self.server
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.changes.subscribe()
    }
    fn call(&self, action: &str, input: Vec<u8>) -> PluginOperation<'_, Vec<u8>> {
        let action = action.to_owned();
        Box::pin(async move {
            match (action.as_str(), &self.source) {
                (PROBE_ACTION, Some(jobs)) => {
                    let (reply, answer) = tokio::sync::oneshot::channel();
                    jobs.lock()
                        .map_err(|_| "poisoned")?
                        .send((input, reply))
                        .map_err(|_| "gone")?;
                    answer.await.map_err(|_| "no answer")
                }
                (EXPECT_ACTION, None) => {
                    let request: ExpectRequest =
                        serde_json::from_slice(&input).map_err(|_| "bad")?;
                    serde_json::to_vec(&ingress_probe::expectations().answer(&request))
                        .map_err(|_| "bad")
                }
                _ => Err(infraternal_plugin_api::node_channel::CALL_REFUSED),
            }
        })
    }
}

/// The server's node: local control connection, public address from the origin.
fn target_facts() -> Facts {
    Facts {
        node: NodeId(1),
        server: true,
        publish: false,
        mesh_port: 10254,
        public_ip: None,
        candidates: NodeCandidates {
            guess: Some("127.0.0.1:10254".parse().expect("loopback")),
            ..NodeCandidates::default()
        },
    }
}

/// The outside node.
fn source_facts() -> Facts {
    let address = SocketAddr::from((SOURCE, 10254));
    Facts {
        node: NodeId(2),
        server: false,
        publish: false,
        mesh_port: 10254,
        public_ip: Some(address.ip()),
        candidates: NodeCandidates {
            guess: Some(address),
            reflexive: Some(address),
            ..NodeCandidates::default()
        },
    }
}

/// Wait until no check of the target runs, then return its results by listener.
async fn settled(checks: &IngressChecks) -> Vec<(Listener, Status)> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let results = checks.results_for(NodeId(1));
        if results.len() == 2
            && results
                .iter()
                .all(|result| result.status != Status::Checking)
        {
            return results
                .into_iter()
                .map(|result| (result.listener, result.status))
                .collect();
        }
        assert!(
            Instant::now() < deadline,
            "checks never finished: {results:?}"
        );
        // sleep: polls the checker while its real network checks run.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A provider firewall in front of the target turns both listeners from reachable to blocked.
#[test]
#[ignore = "Run in disposable network namespaces with CAP_NET_ADMIN."]
fn a_provider_firewall_in_front_of_the_host_is_reported_as_blocked() {
    ingress_probe::allow_fixture_addresses();
    let _namespaces = topology();
    start_target_listeners();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("coordinator runtime");
    runtime.block_on(async {
        let checks = IngressChecks::new("https://198.18.1.2");
        let source = Channel::source();
        let target = Channel::target();
        checks.observe(&source, source_facts());
        let started = Instant::now();
        checks.observe(&target, target_facts());
        let open = settled(&checks).await;
        eprintln!("open path: {open:?} in {:?}", started.elapsed());
        assert_eq!(
            open,
            vec![
                (Listener::Https, Status::Reachable),
                (Listener::Mesh, Status::Reachable)
            ]
        );

        provider_drops_the_listeners();
        // The target's agent restarts: it reconnects and reports the same listeners again.
        checks.forget(NodeId(1), &target);
        let target = Channel::target();
        let started = Instant::now();
        checks.observe(&target, target_facts());
        let blocked = settled(&checks).await;
        eprintln!("provider firewall: {blocked:?} in {:?}", started.elapsed());
        assert_eq!(
            blocked,
            vec![
                (Listener::Https, Status::Blocked),
                (Listener::Mesh, Status::Blocked)
            ]
        );
        // What `mesh.list` carries to the Inbox for this node.
        let json = serde_json::to_value(checks.results_for(NodeId(1))).expect("results JSON");
        eprintln!("mesh.list ingress: {json}");
        assert_eq!(json[0]["status"]["state"], "blocked");
        assert_eq!(json[0]["protocol"], "tcp");
        assert_eq!(json[0]["port"], 443);
        assert_eq!(json[1]["protocol"], "udp");
        assert_eq!(json[1]["address"], "198.18.1.2:10254");
        assert_eq!(json[1]["source"], 2);
    });
}
