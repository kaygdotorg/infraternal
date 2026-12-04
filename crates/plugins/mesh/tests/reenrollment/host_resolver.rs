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
/// Each wire question gets a different ID even though the fixture disables caches.
static NEXT_ID: AtomicU16 = AtomicU16::new(0);

/// Checks the stub's A answer over the requested transport.
fn query(stub: SocketAddr, tcp: bool, name: &str) -> Option<Ipv4Addr> {
    let mut message = Message::query();
    message.metadata.id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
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
    reply.answers.iter().find_map(|record| match &record.data {
        RData::A(address) => Some(address.0),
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
    eprintln!("host_stub backend={backend} dnsmasq_before_after={pid:?}");
    let changed = fixture_restart_snapshot(4, key);
    measure(stub, "failure", false, || {
        refuse_backend_update();
        assert!(node.chunk(changed.clone()).is_err());
        allow_backend_update();
        assert_eq!(
            query(stub, false, "reenrolled.internal."),
            Some([10, 254, 0, 4].into())
        );
    });
    measure(stub, "replay", backend == "networkmanager", || {
        assert!(node.chunk(changed).unwrap());
        expect_answer(stub, false, "reenrolled.internal.", [10, 254, 0, 4].into());
    });
    if backend == "resolved" {
        let mut next = fixture_restart_snapshot(3, key);
        next.version = 5;
        next.dns_suffix = "other.home.arpa".to_owned();
        let new_owner = serde_json::from_value(serde_json::json!({
            "peer": {"key": super::PublicKey([9; 32]), "addresses": {"ipv4": "10.254.0.4", "ipv6": "fd01::9"},
                "endpoint": null},
            "inbound": "All", "outbound": "All"
        })).unwrap();
        next.upserted
            .insert(infraternal_plugin_mesh::policy::model::NodeId(9), new_owner);
        refuse_backend_update();
        assert!(node.chunk(next.clone()).is_err());
        assert_eq!(
            UdpSocket::bind((Ipv4Addr::new(10, 254, 0, 4), 0))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AddrNotAvailable
        );
        expect_answer(stub, false, "reenrolled.internal.", [10, 254, 0, 3].into());
        allow_backend_update();
        assert!(node.chunk(next).unwrap());
    }
    node.down().unwrap();

    let child_path = path.join("crash");
    let mut builder = std::fs::DirBuilder::new();
    use std::os::unix::fs::DirBuilderExt;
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
}
