//! Tests for the coordinator's outside reachability checks (#705, J1856): the source choice, and
//! the whole check flow against fake node channels whose "network" either delivers or drops.
#![expect(
    clippy::unwrap_used,
    reason = "a malformed fixture literal or fake reply must stop the test loudly"
)]

use super::*;
use infraternal_plugin_api::PluginOperation;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The shared fake network: whether traffic from outside reaches the target, and the tokens
/// that arrived.
#[derive(Default)]
struct Network {
    /// Whether the "provider firewall" in front of the target lets traffic through.
    open: AtomicBool,
    /// Tokens the fake target has armed and whether each arrived.
    armed: Mutex<BTreeMap<String, bool>>,
    /// Pending source requests: ID to the check.
    started: Mutex<BTreeMap<String, Check>>,
    /// How many `start` calls sources received.
    starts: AtomicUsize,
    /// Whether the target's engine can see tokens (false models kernel `WireGuard`).
    kernel: AtomicBool,
}

/// A fake node: answers the two ingress actions against the shared [`Network`].
struct Fake {
    /// Whether this is the server's own node.
    server: bool,
    /// The network it shares with the other fakes.
    network: Arc<Network>,
    /// The change source the trait requires; never fired.
    changes: tokio::sync::watch::Sender<()>,
}

impl Fake {
    /// A fake node channel on `network`.
    fn channel(server: bool, network: &Arc<Network>) -> Arc<dyn NodeChannel> {
        Arc::new(Self {
            server,
            network: network.clone(),
            changes: tokio::sync::watch::Sender::new(()),
        })
    }

    /// The fake node's answer to one action.
    fn answer(&self, action: &str, input: &[u8]) -> serde_json::Value {
        let network = &self.network;
        match action {
            PROBE_ACTION => match serde_json::from_slice::<ProbeRequest>(input).unwrap() {
                ProbeRequest::Start { id, checks } => {
                    network.starts.fetch_add(1, Ordering::SeqCst);
                    let check = checks[0].clone();
                    if check.kind == CheckKind::Mesh && network.open.load(Ordering::SeqCst) {
                        let token = check.token.clone().unwrap();
                        if let Some(seen) = network.armed.lock().unwrap().get_mut(&token) {
                            *seen = true;
                        }
                    }
                    network.started.lock().unwrap().insert(id, check);
                    serde_json::json!({"accepted": true})
                }
                ProbeRequest::Result { id } => {
                    let Some(check) = network.started.lock().unwrap().remove(&id) else {
                        return serde_json::json!({"accepted": false});
                    };
                    let outcome = match check.kind {
                        CheckKind::Mesh => Outcome::Sent,
                        _ if network.open.load(Ordering::SeqCst) => Outcome::Answered,
                        _ => Outcome::NoAnswer,
                    };
                    serde_json::json!({"accepted": true, "done": true, "outcomes": [outcome]})
                }
            },
            EXPECT_ACTION => {
                let supported = !network.kernel.load(Ordering::SeqCst);
                match serde_json::from_slice::<ExpectRequest>(input).unwrap() {
                    ExpectRequest::Arm { token, .. } => {
                        if supported {
                            network.armed.lock().unwrap().insert(token, false);
                        }
                        serde_json::json!({"supported": supported, "seen": supported})
                    }
                    ExpectRequest::Take { token } => {
                        let seen = network
                            .armed
                            .lock()
                            .unwrap()
                            .remove(&token)
                            .unwrap_or(false);
                        serde_json::json!({"supported": supported, "seen": seen})
                    }
                }
            }
            other => panic!("unexpected action {other}"),
        }
    }
}

impl NodeChannel for Fake {
    fn id(&self) -> &'static str {
        "fake"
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
        let reply = serde_json::to_vec(&self.answer(action, &input)).unwrap();
        Box::pin(async move { Ok(reply) })
    }
}

/// The server node's facts: its control connection is local, its address is the origin's.
fn server_facts() -> Facts {
    Facts {
        node: NodeId(1),
        server: true,
        publish: false,
        mesh_port: 10254,
        public_ip: None,
        candidates: NodeCandidates {
            guess: Some("127.0.0.1:10254".parse().unwrap()),
            ..NodeCandidates::default()
        },
    }
}

/// An ordinary node seen from the public address `ip`.
fn node_facts(id: u64, ip: &str, publish: bool) -> Facts {
    let address: SocketAddr = format!("{ip}:10254").parse().unwrap();
    Facts {
        node: NodeId(id),
        server: false,
        publish,
        mesh_port: 10254,
        public_ip: Some(address.ip()),
        candidates: NodeCandidates {
            guess: Some(address),
            reflexive: Some(address),
            ..NodeCandidates::default()
        },
    }
}

/// Let every spawned check run to its end. Time is paused, so the checks' collection waits
/// pass at once.
async fn settle(checks: &IngressChecks) {
    for _ in 0..200 {
        tokio::task::yield_now().await;
        // sleep: advances paused time past the checks' collection waits.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let busy = checks
            .subscribe()
            .borrow()
            .values()
            .flatten()
            .any(|result| result.status == Status::Checking);
        if !busy {
            return;
        }
    }
    panic!("a check never finished");
}

/// The status of one listener of one node.
fn status(checks: &IngressChecks, node: u64, listener: Listener) -> Option<Status> {
    checks
        .results_for(NodeId(node))
        .into_iter()
        .find(|result| result.listener == listener)
        .map(|result| result.status)
}

/// An open path passes both of the server's listeners, checked from the outside node.
#[tokio::test(start_paused = true)]
async fn an_open_path_is_reachable() {
    let network = Arc::new(Network::default());
    network.open.store(true, Ordering::SeqCst);
    let checks = IngressChecks::new("https://8.8.8.8");
    checks.observe(
        &Fake::channel(false, &network),
        node_facts(2, "9.9.9.9", false),
    );
    checks.observe(&Fake::channel(true, &network), server_facts());
    settle(&checks).await;
    assert_eq!(status(&checks, 1, Listener::Https), Some(Status::Reachable));
    assert_eq!(status(&checks, 1, Listener::Mesh), Some(Status::Reachable));
    let mesh = checks.results_for(NodeId(1));
    assert!(mesh.iter().all(|result| result.source == Some(NodeId(2))));
    assert!(
        mesh.iter()
            .any(|result| result.address == Some("8.8.8.8:10254".parse().unwrap()))
    );
    assert!(
        status(&checks, 2, Listener::Mesh).is_none(),
        "an ordinary node is not checked"
    );
}

/// A provider firewall that drops everything makes both listeners blocked, never a pass.
#[tokio::test(start_paused = true)]
async fn a_dropping_path_is_blocked() {
    let network = Arc::new(Network::default());
    let checks = IngressChecks::new("https://8.8.8.8:8443");
    checks.observe(
        &Fake::channel(false, &network),
        node_facts(2, "9.9.9.9", false),
    );
    checks.observe(&Fake::channel(true, &network), server_facts());
    settle(&checks).await;
    assert_eq!(status(&checks, 1, Listener::Https), Some(Status::Blocked));
    assert_eq!(status(&checks, 1, Listener::Mesh), Some(Status::Blocked));
    let https = checks.results_for(NodeId(1));
    assert_eq!(https[0].port, 8443, "the origin's own port");
    assert_eq!(https[0].protocol, "tcp");
}

/// With no machine outside the target's network the result says so, and the check runs again
/// when one attaches.
#[tokio::test(start_paused = true)]
async fn no_outside_machine_is_reported_then_retried_when_one_joins() {
    let network = Arc::new(Network::default());
    network.open.store(true, Ordering::SeqCst);
    let checks = IngressChecks::new("https://8.8.8.8");
    // Same public address as the server: inside its network, so not a source.
    checks.observe(
        &Fake::channel(false, &network),
        node_facts(3, "8.8.8.8", false),
    );
    checks.observe(&Fake::channel(true, &network), server_facts());
    settle(&checks).await;
    assert_eq!(
        status(&checks, 1, Listener::Https),
        Some(Status::NotChecked(NotChecked::NoOutsideMachine))
    );
    assert_eq!(network.starts.load(Ordering::SeqCst), 0, "nothing was sent");
    checks.observe(
        &Fake::channel(false, &network),
        node_facts(2, "9.9.9.9", false),
    );
    settle(&checks).await;
    assert_eq!(status(&checks, 1, Listener::Https), Some(Status::Reachable));
    assert_eq!(status(&checks, 1, Listener::Mesh), Some(Status::Reachable));
}

/// A publish node's mesh port is checked again only when its address or port changes.
#[tokio::test(start_paused = true)]
async fn only_an_address_change_starts_a_new_check() {
    let network = Arc::new(Network::default());
    network.open.store(true, Ordering::SeqCst);
    let checks = IngressChecks::new("https://8.8.8.8");
    let server = Fake::channel(true, &network);
    let publish = Fake::channel(false, &network);
    checks.observe(&server, server_facts());
    checks.observe(&publish, node_facts(4, "1.1.1.1", true));
    settle(&checks).await;
    let after_first = network.starts.load(Ordering::SeqCst);
    assert_eq!(status(&checks, 4, Listener::Mesh), Some(Status::Reachable));
    // The same report again, many times: no new check.
    for _ in 0..10 {
        checks.observe(&publish, node_facts(4, "1.1.1.1", true));
        checks.observe(&server, server_facts());
    }
    settle(&checks).await;
    assert_eq!(network.starts.load(Ordering::SeqCst), after_first);
    // A new public address: exactly one new check.
    checks.observe(&publish, node_facts(4, "1.0.0.1", true));
    settle(&checks).await;
    assert_eq!(network.starts.load(Ordering::SeqCst), after_first + 1);
    let result = &checks.results_for(NodeId(4))[0];
    assert_eq!(result.address, Some("1.0.0.1:10254".parse().unwrap()));
    // A publish node that is unassigned drops its result.
    checks.observe(&publish, node_facts(4, "1.0.0.1", false));
    assert_eq!(checks.results_for(NodeId(4)), Vec::new());
}

/// Once the checks are done, nothing runs: an hour of idle time sends no request.
#[tokio::test(start_paused = true)]
async fn nothing_runs_while_idle() {
    let network = Arc::new(Network::default());
    network.open.store(true, Ordering::SeqCst);
    let checks = IngressChecks::new("https://8.8.8.8");
    checks.observe(
        &Fake::channel(false, &network),
        node_facts(2, "9.9.9.9", false),
    );
    checks.observe(&Fake::channel(true, &network), server_facts());
    settle(&checks).await;
    let done = network.starts.load(Ordering::SeqCst);
    let mut changes = checks.subscribe();
    changes.borrow_and_update();
    // sleep: an hour of paused time; any timer in the checker would fire inside it.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(network.starts.load(Ordering::SeqCst), done);
    assert!(!changes.has_changed().unwrap(), "no result moved");
}

/// A kernel `WireGuard` target cannot see tokens; its mesh port is reported as not checked.
#[tokio::test(start_paused = true)]
async fn a_kernel_engine_target_is_not_checked() {
    let network = Arc::new(Network::default());
    network.open.store(true, Ordering::SeqCst);
    network.kernel.store(true, Ordering::SeqCst);
    let checks = IngressChecks::new("https://8.8.8.8");
    checks.observe(
        &Fake::channel(false, &network),
        node_facts(2, "9.9.9.9", false),
    );
    checks.observe(&Fake::channel(true, &network), server_facts());
    settle(&checks).await;
    assert_eq!(
        status(&checks, 1, Listener::Mesh),
        Some(Status::NotChecked(NotChecked::KernelEngine))
    );
    assert_eq!(status(&checks, 1, Listener::Https), Some(Status::Reachable));
}

/// An origin that resolves only to a private address is not checked, and nothing is sent.
#[tokio::test(start_paused = true)]
async fn a_private_origin_is_not_checked() {
    let network = Arc::new(Network::default());
    let checks = IngressChecks::new("https://10.0.0.5");
    checks.observe(
        &Fake::channel(false, &network),
        node_facts(2, "9.9.9.9", false),
    );
    checks.observe(&Fake::channel(true, &network), server_facts());
    settle(&checks).await;
    assert_eq!(
        status(&checks, 1, Listener::Https),
        Some(Status::NotChecked(NotChecked::NoPublicAddress))
    );
    assert_eq!(network.starts.load(Ordering::SeqCst), 0);
}

/// A source is outside only when none of its public addresses shares the target's network.
#[test]
fn outside_needs_a_public_address_in_another_network() {
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    assert!(outside(&[ip("9.9.9.9")], ip("8.8.8.8"), &[]));
    assert!(
        !outside(&[], ip("8.8.8.8"), &[]),
        "no public address proves nothing"
    );
    assert!(!outside(&[ip("8.8.8.8")], ip("8.8.8.8"), &[]));
    assert!(!outside(&[ip("9.9.9.9")], ip("8.8.8.8"), &[ip("9.9.9.9")]));
    assert!(
        !outside(&[ip("2a01:4f8:1:2::5")], ip("2a01:4f8:1:2::9"), &[]),
        "one IPv6 /64 is one network"
    );
    assert!(outside(
        &[ip("2a01:4f8:1:3::5")],
        ip("2a01:4f8:1:2::9"),
        &[]
    ));
}

/// Sources are chosen in a fixed order: the server's node, publish nodes, then the rest, by ID.
#[test]
fn sources_are_chosen_deterministically() {
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    let candidate = |node: u64, server: bool, publish: bool, public: &str| Candidate {
        node: NodeId(node),
        server,
        publish,
        public: vec![ip(public)],
    };
    let roster = vec![
        candidate(7, false, false, "7.7.7.7"),
        candidate(5, false, true, "5.5.5.5"),
        candidate(3, false, false, "3.3.3.3"),
        candidate(1, true, false, "1.1.1.1"),
        candidate(9, false, false, "8.8.8.8"),
    ];
    assert_eq!(
        choose_sources(NodeId(9), ip("8.8.8.8"), &[], &roster),
        vec![NodeId(1), NodeId(5)]
    );
    assert_eq!(
        choose_sources(NodeId(1), ip("1.1.1.1"), &[], &roster),
        vec![NodeId(5), NodeId(3)]
    );
    let mut reversed = roster.clone();
    reversed.reverse();
    assert_eq!(
        choose_sources(NodeId(1), ip("1.1.1.1"), &[], &reversed),
        vec![NodeId(5), NodeId(3)],
        "the roster's order does not matter"
    );
}
