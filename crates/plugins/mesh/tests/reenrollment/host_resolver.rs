//! Measures host-stub availability under overlapping UDP and TCP requests.

use super::{fixture_restart_snapshot, restart_snapshot};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use infraternal_plugin_mesh::node::{EngineKind, Node};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU16, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Apply a fixed deadline to every probe so one unavailable stub cannot stop sampling.
const TIMEOUT: Duration = Duration::from_millis(25);
/// Each wire question gets a different ID so a queued reply cannot satisfy the next probe.
static NEXT_ID: AtomicU16 = AtomicU16::new(0);

/// Checks the stub's A answer over the requested transport.
fn query_message(stub: SocketAddr, tcp: bool, name: &str, kind: RecordType) -> Option<Message> {
    let mut message = Message::query();
    message.metadata.id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    let body = message.to_vec().unwrap();
    let reply = if tcp {
        let mut stream = TcpStream::connect_timeout(&stub, TIMEOUT).ok()?;
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        let size = u16::try_from(body.len()).unwrap().to_be_bytes();
        stream.write_all(&[size.as_slice(), &body].concat()).ok()?;
        let mut size = [0; 2];
        stream.read_exact(&mut size).ok()?;
        let mut reply = vec![0; usize::from(u16::from_be_bytes(size))];
        stream.read_exact(&mut reply).ok()?;
        reply
    } else {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.connect(stub).ok()?;
        socket.send(&body).ok()?;
        let mut buffer = [0; 1232];
        let length = socket.recv(&mut buffer).ok()?;
        buffer[..length].to_vec()
    };
    let reply = Message::from_vec(&reply).ok()?;
    if reply.id != message.id {
        return None;
    }
    Some(reply)
}

/// Reads one IPv4 answer from the stub.
fn query(stub: SocketAddr, tcp: bool, name: &str) -> Option<Ipv4Addr> {
    query_message(stub, tcp, name, RecordType::A)?
        .answers
        .iter()
        .find_map(|record| match &record.data {
            RData::A(address) => Some(address.0),
            _ => None,
        })
}

/// Proves ordinary IPv4 and IPv6 reverse lookups stay with the native upstream.
fn check_reverse(stub: SocketAddr) {
    let ipv6 = std::net::Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2);
    let reverse = format!("{:032x}", u128::from(ipv6))
        .chars()
        .rev()
        .map(|digit| digit.to_string())
        .collect::<Vec<_>>()
        .join(".");
    for name in ["2.0.254.10.in-addr.arpa.", &format!("{reverse}.ip6.arpa.")] {
        let response = query_message(stub, false, name, RecordType::PTR).unwrap();
        assert_eq!(response.answers, [] as [hickory_proto::rr::Record; 0]);
        assert_eq!(
            response.metadata.response_code,
            hickory_proto::op::ResponseCode::NXDomain
        );
    }
}

/// Reads an IPv6 answer using real host stub transport.
fn query_aaaa(stub: SocketAddr, name: &str) -> Option<std::net::Ipv6Addr> {
    query_message(stub, false, name, RecordType::AAAA)?
        .answers
        .iter()
        .find_map(|record| match &record.data {
            RData::AAAA(a) => Some(a.0),
            _ => None,
        })
}

/// Waits for a specific answer instead of assuming the resolver has finished an update.
fn expect_answer(stub: SocketAddr, tcp: bool, name: &str, address: Ipv4Addr) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while query(stub, tcp, name) != Some(address) {
        assert!(Instant::now() < deadline, "stub did not answer {name}");
        // sleep: the next network probe checks when the independently running stub is ready.
        thread::sleep(Duration::from_millis(1));
    }
}

/// Samples both DNS classes on both transports before, during and after a phase.
fn measure(stub: SocketAddr, phase: &str, allow_failures: bool, action: impl FnOnce()) {
    let stopped = AtomicBool::new(false);
    thread::scope(|scope| {
        let mut probes = Vec::new();
        let (ready, started) = mpsc::channel();
        for tcp in [false, true] {
            for mesh in [false, true] {
                let ready = ready.clone();
                let stopped = &stopped;
                probes.push(scope.spawn(move || {
                    let name = if mesh { "reenrolled.internal." } else { "outside.test." };
                    let mut previous = Instant::now();
                    let (mut count, mut failed, mut gap) = (0, 0, Duration::ZERO);
                    while !stopped.load(Ordering::Acquire) {
                        let ok = query(stub, tcp, name).is_some_and(|answer| {
                            if mesh {
                                matches!(answer.octets(), [10, 254, 0, 2..=4])
                            } else {
                                answer == Ipv4Addr::new(127, 0, 0, 3)
                            }
                        });
                        count += 1;
                        if ok {
                            gap = gap.max(previous.elapsed());
                            previous = Instant::now();
                        } else {
                            failed += 1;
                        }
                        if count == 1 {
                            ready.send(ok).unwrap();
                        }
                        // sleep: space the probes by one millisecond to measure reply gaps.
                        thread::sleep(Duration::from_millis(1));
                    }
                    eprintln!(
                        "host_stub phase={phase} mesh={mesh} tcp={tcp} queries={count} failed={failed} longest_gap_us={}",
                        gap.max(previous.elapsed()).as_micros(),
                    );
                    failed == 0 || allow_failures
                }));
            }
        }
        let ready = (0..4)
            .map(|_| started.recv_timeout(Duration::from_secs(1)))
            .collect::<Vec<_>>();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(
                ready.iter().all(|ready| matches!(ready, Ok(true))),
                "{phase}: {ready:?}"
            );
            // sleep: collect a baseline from all four streams before changing the route.
            thread::sleep(Duration::from_millis(20));
            action();
            // sleep: keep sampling after the change to include any late replies or failures.
            thread::sleep(Duration::from_millis(40));
        }));
        stopped.store(true, Ordering::Release);
        let probes_passed = probes
            .into_iter()
            .map(|probe| probe.join().unwrap())
            .collect::<Vec<_>>();
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
        assert!(
            probes_passed.into_iter().all(|ok| ok),
            "{phase}: a live lookup failed"
        );
    });
}

/// Returns the dnsmasq plugin PID from this fixture's private process namespace.
fn dnsmasq_pid() -> Option<String> {
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .find_map(|entry| {
            let comm = std::fs::read_to_string(entry.path().join("comm")).ok()?;
            (comm.trim() == "dnsmasq").then(|| entry.file_name().to_string_lossy().into_owned())
        })
}

/// Makes the selected backend command fail inside the private resolver fixture.
fn refuse_backend_update() {
    std::fs::write("/run/j1743-refuse-dns", []).unwrap();
}

/// Checks the backend reached the failing command and allows its next update.
fn allow_backend_update() {
    assert!(Path::new("/run/j1743-dns-command-refused").exists());
    std::fs::remove_file("/run/j1743-dns-command-refused").unwrap();
    std::fs::remove_file("/run/j1743-refuse-dns").unwrap();
}

/// Forces a real cache refusal and proves that both record families fence reuse.
fn cached_addresses_hold_reuse(node: &mut Node, stub: SocketAddr, key: super::PublicKey) {
    use std::net::Ipv6Addr;
    let prior = "reenrolled.internal.";
    let assigned = "replacement.internal.";
    let old4 = Ipv4Addr::new(10, 254, 0, 4);
    let old6: Ipv6Addr = "fd01::4".parse().unwrap();
    let peer = infraternal_plugin_mesh::policy::model::NodeId(9);
    assert_eq!(query(stub, false, prior), Some(old4));
    assert_eq!(query_aaaa(stub, prior), Some(old6));
    let mut next = fixture_restart_snapshot(3, key);
    next.version = 5;
    next.name = Some("newlocal".to_owned());
    let new_peer = serde_json::from_value(serde_json::json!({
        "peer": {
            "key": super::PublicKey([9; 32]),
            "addresses": {"ipv4": "10.254.0.4", "ipv6": "fd01::4"},
            "endpoint": null
        },
        "inbound": "All", "outbound": "All"
    }))
    .unwrap();
    next.upserted.insert(peer, new_peer);
    next.peer_names.insert(peer, "replacement".to_owned());
    let pid = dnsmasq_pid();
    std::fs::write("/run/j1802-hold-cache", []).unwrap();
    assert!(node.chunk(next.clone()).is_err());
    assert!(Path::new("/run/j1802-clear-refused").exists());
    assert!(!node.config().unwrap().peers.contains_key(&peer));
    assert_eq!(query(stub, false, prior), Some(old4));
    assert_eq!(query_aaaa(stub, prior), Some(old6));
    std::fs::remove_file("/run/j1802-hold-cache").unwrap();
    let start = Instant::now();
    assert!(node.chunk(next).unwrap());
    assert!(node.config().unwrap().peers.contains_key(&peer));
    for tcp in [false, true] {
        for kind in [RecordType::A, RecordType::AAAA] {
            let response = query_message(stub, tcp, prior, kind).unwrap();
            assert!(
                response.answers.is_empty(),
                "{tcp}:{kind:?} {:?}",
                response.answers
            );
        }
    }
    assert_eq!(query(stub, false, assigned), Some(old4));
    assert_eq!(query_aaaa(stub, assigned), Some(old6));
    assert_eq!(dnsmasq_pid(), pid);
    check_reverse(stub);
    eprintln!(
        "stock_nm_cached_A_AAAA_withheld=true verified_withdrawal_and_reuse_us={}",
        start.elapsed().as_micros()
    );
}

/// An unsafe native hosts file cannot prevent policy from withdrawing its old peer.
fn hosts_file_refusal_does_not_delay_revocation() {
    use infraternal_plugin_api::AgentPlugin as _;
    use infraternal_plugin_mesh::node_actions::MeshNodePlugin;
    use std::{
        fs,
        os::unix::fs::symlink,
        sync::{Arc, Mutex},
    };
    let state = Path::new("/run/j1743/hosts");
    fs::DirBuilder::new().mode(0o700).create(state).unwrap();
    let mut node = Node::restore_with_engine(state, EngineKind::GotaTun).unwrap();
    let key = node.up().unwrap().public_key;
    let old_peer = infraternal_plugin_mesh::policy::model::NodeId(9);
    let new_owner = infraternal_plugin_mesh::policy::model::NodeId(10);
    let policy = serde_json::json!({
        "peer": {"key": super::PublicKey([9; 32]), "addresses": {"ipv4": "10.254.0.9", "ipv6": "fd01::9"},
            "endpoint": null},
        "inbound": "All", "outbound": "All"
    });
    let mut initial = restart_snapshot(2, key);
    "mesh.example".clone_into(&mut initial.dns_suffix);
    initial
        .upserted
        .insert(old_peer, serde_json::from_value(policy.clone()).unwrap());
    initial.peer_names.insert(old_peer, "withdrawn".to_owned());
    assert!(node.chunk(initial.clone()).unwrap());
    assert_eq!(node.dns_state()["mode"], "hosts");
    fs::rename("/etc/hosts", "/etc/hosts-fixture").unwrap();
    symlink("/etc/hosts-fixture", "/etc/hosts").unwrap();
    let observed = Arc::new(Mutex::new(None));
    let capture = observed.clone();
    let mut plugin =
        MeshNodePlugin::from_node(node).with_configuration_observer(Arc::new(move |config, _| {
            *capture.lock().unwrap() = config;
            Ok(())
        }));
    initial.version = 3;
    initial.upserted.clear();
    initial.peer_names.clear();
    let mut peer =
        serde_json::from_value::<infraternal_plugin_mesh::dataplane::PeerPolicy>(policy).unwrap();
    peer.peer.key = super::PublicKey([10; 32]);
    initial.upserted.insert(new_owner, peer);
    initial
        .peer_names
        .insert(new_owner, "replacement".to_owned());
    let input = serde_json::to_vec(&initial).unwrap();
    let start = Instant::now();
    let reply: serde_json::Value =
        serde_json::from_slice(&plugin.call("mesh.configure", &input).unwrap()).unwrap();
    eprintln!(
        "hosts_refusal_policy_reply_us={}",
        start.elapsed().as_micros()
    );
    let view = observed.lock().unwrap();
    let config = view.as_ref().unwrap();
    assert!(!config.peers.contains_key(&old_peer));
    assert!(!config.peers.contains_key(&new_owner));
    assert_eq!(reply["applied"], true);
    assert_eq!(reply["reuse_pending"], true);
    drop(view);
    let refused: serde_json::Value =
        serde_json::from_slice(&plugin.call("mesh.configure", &input).unwrap()).unwrap();
    assert_eq!(refused["reuse_pending"], true);
    assert!(
        fs::read_to_string("/etc/hosts-fixture")
            .unwrap()
            .contains("withdrawn.mesh.example")
    );
    fs::remove_file("/etc/hosts").unwrap();
    fs::rename("/etc/hosts-fixture", "/etc/hosts").unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let retry: serde_json::Value =
            serde_json::from_slice(&plugin.call("mesh.configure", &input).unwrap()).unwrap();
        if retry["reuse_pending"] == false && retry["dns_pending"] == false {
            break;
        }
        assert!(Instant::now() < until, "hosts withdrawal did not settle");
        // sleep: pace replays while the hosts-file worker runs.
        std::thread::sleep(Duration::from_millis(10));
    }
    let hosts = fs::read_to_string("/etc/hosts").unwrap();
    assert!(!hosts.contains("withdrawn.mesh.example"));
    assert!(hosts.contains("replacement.mesh.example"));
    plugin.call("mesh.down", b"{}").unwrap();
}

/// A real systemd-resolved or `NetworkManager` dnsmasq stub survives live handoff and retry.
#[test]
#[ignore = "Needs the isolated real resolver fixture from #761."]
fn dns_host_stub_handoff_and_restart() {
    let backend = std::env::var("J1743_DNS_RESOLVER").unwrap();
    let stub = SocketAddr::from((
        std::env::var("J1743_DNS_STUB")
            .unwrap()
            .parse::<Ipv4Addr>()
            .unwrap(),
        53,
    ));
    let path = Path::new("/run/j1743");
    let mut node = Node::restore_with_engine(path, EngineKind::GotaTun).unwrap();
    let key = node.up().unwrap().public_key;
    assert!(node.chunk(restart_snapshot(2, key)).unwrap());
    let dns = node.dns_state();
    assert_eq!(dns["mode"], backend, "resolver setup state: {dns}");
    expect_answer(stub, false, "reenrolled.internal.", [10, 254, 0, 2].into());
    expect_answer(stub, true, "outside.test.", [127, 0, 0, 3].into());
    let pid = dnsmasq_pid();
    assert_eq!(pid.is_some(), backend == "networkmanager");
    if backend == "networkmanager" {
        check_reverse(stub);
    }
    assert_eq!(
        query_aaaa(stub, "reenrolled.internal."),
        Some("fd01::2".parse().unwrap())
    );
    measure(stub, "cutover", false, || {
        assert!(node.chunk(restart_snapshot(3, key)).unwrap());
        assert_eq!(
            query(stub, false, "reenrolled.internal."),
            Some([10, 254, 0, 3].into())
        );
    });
    assert_eq!(
        dnsmasq_pid(),
        pid,
        "an address change restarted the DNS plugin"
    );
    assert_eq!(
        query_aaaa(stub, "reenrolled.internal."),
        Some("fd01::3".parse().unwrap())
    );
    if backend == "networkmanager" {
        check_reverse(stub);
    }
    eprintln!("host_stub backend={backend} dnsmasq_before_after={pid:?}");
    let changed = fixture_restart_snapshot(4, key);
    measure(stub, "failure", false, || {
        refuse_backend_update();
        assert!(node.chunk(changed.clone()).is_err());
        allow_backend_update();
        assert!(
            matches!(
                query(stub, false, "reenrolled.internal.").map(|address| address.octets()),
                Some([10, 254, 0, 3 | 4])
            ),
            "the live stub did not answer during the backend failure"
        );
    });
    measure(stub, "replay", backend == "networkmanager", || {
        assert!(node.chunk(changed).unwrap());
        expect_answer(stub, false, "reenrolled.internal.", [10, 254, 0, 4].into());
    });
    if backend == "networkmanager" {
        cached_addresses_hold_reuse(&mut node, stub, key);
    } else {
        let mut next = fixture_restart_snapshot(3, key);
        next.version = 5;
        "other.home.arpa".clone_into(&mut next.dns_suffix);
        let new_owner = serde_json::from_value(serde_json::json!({
            "peer": {"key": super::PublicKey([9; 32]), "addresses": {"ipv4": "10.254.0.4", "ipv6": "fd01::9"},
                "endpoint": null},
            "inbound": "All", "outbound": "All"
        })).unwrap();
        next.upserted
            .insert(infraternal_plugin_mesh::policy::model::NodeId(9), new_owner);
        refuse_backend_update();
        assert!(node.chunk(next.clone()).is_err());
        assert!(node.config().unwrap().peers.is_empty());
        // The old listener stays local while the new peer remains off the packet path.
        assert!(UdpSocket::bind((Ipv4Addr::new(10, 254, 0, 4), 0)).is_ok());

        expect_answer(stub, false, "reenrolled.internal.", [10, 254, 0, 3].into());
        allow_backend_update();
        assert!(node.chunk(next).unwrap());
    }
    node.down().unwrap();

    let child_path = path.join("crash");
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700).create(&child_path).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "dns_handoff_restart_child", "--nocapture"])
        .env("J1743_DNS_RESTART_STATE", &child_path)
        .env("J1743_DNS_RESTART_WAIT", "1")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    expect_answer(stub, false, "reenrolled.internal.", [10, 254, 0, 2].into());
    let mut trigger = child.stdin.take().unwrap();
    let pid = dnsmasq_pid();
    let mut restored = None;
    measure(stub, "restart", true, || {
        trigger.write_all(&[1]).unwrap();
        drop(trigger);
        assert_eq!(child.wait().unwrap().code(), Some(53));
        let stopped = Instant::now();
        refuse_backend_update();
        let mut node = Node::restore_with_engine(&child_path, EngineKind::GotaTun).unwrap();
        let key = node.config().unwrap().local_key.unwrap();
        let expected = Some([10, 254, 0, 3].into());
        let endpoint = (Ipv4Addr::LOCALHOST, infraternal_plugin_mesh::dns::DNS_PORT).into();
        let upstream_answer = query(endpoint, false, "reenrolled.internal.");
        assert_eq!(upstream_answer, expected);
        let restored_us = stopped.elapsed().as_micros();
        // The stub can still have a request outstanding to the dead socket.
        // Measure the time until it returns a real reply from the restored one.
        expect_answer(stub, false, "reenrolled.internal.", [10, 254, 0, 3].into());
        eprintln!(
            "host_stub restart_listener_ready_us={restored_us} crash_to_first_udp_reply_us={}",
            stopped.elapsed().as_micros()
        );
        assert!(node.chunk(fixture_restart_snapshot(3, key)).is_err());
        assert_eq!(dnsmasq_pid(), pid);
        allow_backend_update();
        assert!(node.chunk(fixture_restart_snapshot(3, key)).unwrap());
        if backend == "networkmanager" {
            expect_answer(
                stub,
                false,
                "reenrolled.mesh.home.arpa.",
                [10, 254, 0, 3].into(),
            );
        }
        restored = Some(node);
    });
    restored.unwrap().down().unwrap();
    if backend == "networkmanager" {
        hosts_file_refusal_does_not_delay_revocation();
    }
}
