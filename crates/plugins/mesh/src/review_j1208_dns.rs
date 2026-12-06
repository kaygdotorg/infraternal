//! Proves mesh DNS only ever configures systemd-resolved for its own link, in its own namespace (#584).
//!
//! On compute01 a root test ran two nodes in `unshare -m -n` namespaces. The host's
//! `/run/dbus` stayed visible, so `resolvectl dns infraternal0 ...` turned the name into the
//! namespace's ifindex (3) and the host's systemd-resolved applied mesh DNS to its own link 3
//! (`tailscale0`), and to eth0, docker0 and wt0 from other fixtures. These probes rebuild that
//! shape with nothing real behind it: `scripts/review-j1208-resolved-scope` runs each one alone
//! in throwaway user, mount, PID and network namespaces, with a fake `resolvectl` that only logs
//! its arguments and a stand-in process named like resolved. No real resolver is reachable.
//!
//! The harness prepares an owned mesh link `infraternal0` (a TUN with the infraternal agent's
//! marker) in the probe's namespace, so its index is a real one to compare against.

#![expect(
    clippy::expect_used,
    reason = "isolated review fixtures report setup failures at the exact step that failed"
)]

use super::*;

/// Where the harness's fake `resolvectl` appends one line per call.
const CALLS: &str = "/tmp/j1208/resolvectl.calls";

/// Builds a public-only DNS snapshot for node 10.254.0.1 without touching host networking.
fn records() -> Records {
    let config: crate::dataplane::Config = serde_json::from_value(serde_json::json!({
        "node": 1,
        "version": 1,
        "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd01::1"},
        "default_policy": "Deny",
        "peers": {}
    }))
    .expect("public test configuration");
    Records::from_config(&config).expect("valid DNS snapshot")
}

/// The fake `resolvectl` calls so far, without the read-only `status` probes.
fn changing_calls() -> Vec<String> {
    fs::read_to_string(CALLS)
        .unwrap_or_default()
        .lines()
        .filter(|line| *line != "status")
        .map(str::to_owned)
        .collect()
}

/// Forgets the calls logged so far, so each step checks only its own.
fn clear_calls() {
    fs::write(CALLS, "").expect("reset the fake resolvectl log");
}

/// Runs `ip` with `arguments` from the calling thread's network namespace.
fn ip(arguments: &[&str]) {
    let status = std::process::Command::new("ip")
        .args(arguments)
        .status()
        .expect("run ip");
    assert!(status.success(), "ip {arguments:?} failed");
}

/// Reads the index of `infraternal0` in the calling thread's network namespace.
fn mesh_ifindex() -> u32 {
    crate::wireguard::Device::active_link()
        .expect("read the mesh link")
        .expect("the harness created the mesh link")
        .ifindex
}

/// The incident itself: a node on a thread inside its own network namespace, with an owned mesh
/// link of the same name and the same index as the outer one, must not reach the resolved that
/// lives outside, neither to install nor to revert, and must not fall back to host files.
#[test]
#[ignore = "MESH_REVIEW_PROBE: run with scripts/review-j1208-resolved-scope in throwaway namespaces."]
fn review_j1208_foreign_namespace_never_reaches_resolved() {
    let outer_index = mesh_ifindex();
    let hosts_before = fs::read_to_string(HOSTS_PATH).unwrap_or_default();
    clear_calls();
    let (error, state, removed, inner_index) = std::thread::spawn(|| {
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).expect("a private netns");
        ip(&["link", "set", "lo", "up"]);
        ip(&["tuntap", "add", "dev", "infraternal0", "mode", "tun"]);
        ip(&[
            "link",
            "set",
            "dev",
            "infraternal0",
            "alias",
            "infraternal.mesh.gotatun.v1",
        ]);
        let inner_index = mesh_ifindex();
        let mut integration = DnsIntegration::default();
        let error = integration
            .configure("infraternal0", &records(), 0, false)
            .err();
        let state = integration.state();
        let removed = integration.remove();
        (error, state, removed, inner_index)
    })
    .join()
    .expect("probe thread");
    println!("J1208_OUTER_IFINDEX={outer_index} J1208_INNER_IFINDEX={inner_index}");
    println!("J1208_FOREIGN_CALLS={:?}", changing_calls());
    println!("J1208_FOREIGN_ERROR={error:?}");
    assert!(
        changing_calls().is_empty(),
        "a node in a foreign network namespace changed resolved: {:?}",
        changing_calls()
    );
    let error = error.expect("configure from a foreign namespace must report the refusal");
    assert!(
        error.to_string().contains("network namespace"),
        "the refusal names the cause: {error}"
    );
    assert_eq!(state.mode, "unavailable");
    removed.expect("removing nothing succeeds");
    assert!(
        changing_calls().is_empty(),
        "remove reverted a link that is not ours"
    );
    assert_eq!(
        fs::read_to_string(HOSTS_PATH).unwrap_or_default(),
        hosts_before,
        "a refused node must not fall back to the host's /etc/hosts"
    );
}

/// In resolved's own namespace the owned link is configured by its proven index, never by name,
/// and stop reverts exactly that index.
#[test]
#[ignore = "MESH_REVIEW_PROBE: run with scripts/review-j1208-resolved-scope in throwaway namespaces."]
fn review_j1208_owned_link_is_addressed_by_index_and_reverted_alone() {
    let index = mesh_ifindex().to_string();
    clear_calls();
    let mut integration = DnsIntegration::default();
    integration
        .configure("infraternal0", &records(), 0, false)
        .expect("the owned link in resolved's namespace is configured");
    println!("J1208_OWNED_CALLS={:?}", changing_calls());
    assert_eq!(
        changing_calls(),
        [
            format!("default-route {index} no"),
            format!("dns {index} 10.254.0.1:1053"),
            format!("domain {index} ~internal"),
        ]
    );
    assert_eq!(integration.state().mode, "resolved");
    clear_calls();
    integration
        .configure("infraternal0", &records(), 0, false)
        .expect("an unchanged snapshot is a no-op");
    assert!(changing_calls().is_empty(), "{:?}", changing_calls());
    integration.remove().expect("stop");
    assert_eq!(changing_calls(), [format!("revert {index}")]);
}

/// A link with the mesh name that the infraternal agent did not create (no marker) is refused,
/// and so is a missing link; neither reaches resolved or falls back to host files.
#[test]
#[ignore = "MESH_REVIEW_PROBE: run with scripts/review-j1208-resolved-scope in throwaway namespaces."]
fn review_j1208_unowned_or_missing_link_is_refused() {
    let hosts_before = fs::read_to_string(HOSTS_PATH).unwrap_or_default();
    ip(&[
        "link",
        "set",
        "dev",
        "infraternal0",
        "alias",
        "someone-else",
    ]);
    clear_calls();
    let mut integration = DnsIntegration::default();
    let unowned = integration
        .configure("infraternal0", &records(), 0, false)
        .expect_err("an unmarked link with the mesh name is not ours");
    println!("J1208_UNOWNED_ERROR={unowned}");
    assert!(changing_calls().is_empty(), "{:?}", changing_calls());

    ip(&["link", "del", "dev", "infraternal0"]);
    let missing = integration
        .configure("infraternal0", &records(), 0, false)
        .expect_err("a missing mesh link is refused");
    println!("J1208_MISSING_ERROR={missing}");
    assert!(changing_calls().is_empty(), "{:?}", changing_calls());
    integration.remove().expect("removing nothing succeeds");
    assert!(changing_calls().is_empty(), "{:?}", changing_calls());
    assert_eq!(
        fs::read_to_string(HOSTS_PATH).unwrap_or_default(),
        hosts_before
    );
}

/// When the mesh link disappears after install, stop must not revert whatever now holds the
/// remembered index; resolved already forgot the vanished link's settings.
#[test]
#[ignore = "MESH_REVIEW_PROBE: run with scripts/review-j1208-resolved-scope in throwaway namespaces."]
fn review_j1208_vanished_link_is_not_reverted() {
    clear_calls();
    let mut integration = DnsIntegration::default();
    integration
        .configure("infraternal0", &records(), 0, false)
        .expect("install on the owned link");
    ip(&["link", "del", "dev", "infraternal0"]);
    clear_calls();
    integration.remove().expect("stop after the link vanished");
    assert!(changing_calls().is_empty(), "{:?}", changing_calls());
}

/// Linux split DNS must not route a strict parent of the server's own host name to
/// systemd-resolved, while keeping the D165 suffix equal to the server's name (#580).
#[test]
#[ignore = "MESH_REVIEW_PROBE: run with scripts/review-j1208-resolved-scope in throwaway namespaces."]
fn review_j1208_server_name_is_not_routed_to_resolved() {
    let index = mesh_ifindex().to_string();
    set_protected_server_hosts(["https://test.ssh.kayg.org"]);
    let config: crate::dataplane::Config = serde_json::from_value(serde_json::json!({
        "node": 1,
        "version": 1,
        "name": "linux-host",
        "dns_suffix": "kayg.org",
        "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd01::1"},
        "default_policy": "Deny",
        "peers": {}
    }))
    .expect("public test configuration");
    let snapshot = Records::from_config(&config).expect("valid DNS snapshot");
    clear_calls();
    let mut integration = DnsIntegration::default();
    integration
        .configure("infraternal0", &snapshot, 0, false)
        .expect("internal survives while the server name is refused");
    println!("J1517_LINUX_RESOLVED_CALLS={:?}", changing_calls());
    assert_eq!(
        changing_calls(),
        [
            format!("default-route {index} no"),
            format!("dns {index} 10.254.0.1:1053"),
            format!("domain {index} ~internal"),
        ]
    );
    assert_eq!(integration.state().suffixes, vec!["internal".to_owned()]);
    integration.remove().expect("stop");
    set_protected_server_hosts(std::iter::empty::<&str>());
}

/// Checks the host integration with a public mesh suffix and a native resolver fixture.
///
/// Needs the `relay` feature: it protects a relay host name from the mesh suffix.
#[cfg(feature = "relay")]
#[test]
#[ignore = "MESH_REVIEW_PROBE: run with scripts/review-j1208-resolved-scope in throwaway namespaces."]
fn review_j1679_public_suffix_keeps_native_resolver() {
    assert!(
        Path::new(CALLS).is_file(),
        "isolated resolver fixture required"
    );
    set_protected_server_hosts(["https://coordinator.example.org"]);
    let config: crate::dataplane::Config = serde_json::from_value(serde_json::json!({
        "node": 1, "version": 1, "name": "laptop", "dns_suffix": "coordinator.example.org",
        "addresses": {"ipv4": "10.254.0.1", "ipv6": "fd01::1"},
        "default_policy": "Deny", "peers": {}
    }))
    .expect("public test configuration");
    let snapshot = Records::from_config(&config).expect("valid DNS snapshot");
    let native = fs::read("/etc/resolv.conf").expect("fixture resolver configuration");
    let mut integration = DnsIntegration::default();
    integration
        .configure("infraternal0", &snapshot, 0, false)
        .expect("configure DNS");
    let calls = changing_calls();
    println!(
        "J1679_MODE={:?} J1679_RESOLVED_CALLS={calls:?}",
        integration.state().mode
    );
    assert_eq!(integration.state().mode, "hosts");
    if native == b"nameserver 127.0.0.53\n" {
        assert_eq!(calls, [format!("revert {}", mesh_ifindex())]);
    } else {
        assert!(calls.is_empty(), "{calls:?}");
    }
    assert!(
        !Path::new(NETWORKMANAGER_DNSMASQ_DIRECTORY)
            .join(NETWORKMANAGER_MESH_DNS_FILE)
            .exists()
    );
    assert_eq!(
        fs::read("/etc/resolv.conf").expect("current resolver configuration"),
        native
    );
    let old_hosts = fs::read_to_string(HOSTS_PATH).expect("fixture hosts file");
    assert!(old_hosts.contains("laptop.coordinator.example.org laptop.internal"));
    assert!(
        !old_hosts
            .split_whitespace()
            .any(|word| word == "coordinator.example.org")
    );
    let relay = "laptop.coordinator.example.org";
    set_protected_relay_hosts([relay]);
    integration
        .configure("infraternal0", &snapshot, 0, true)
        .expect("refresh DNS for new relay");
    let hosts = fs::read_to_string(HOSTS_PATH).expect("refreshed hosts file");
    assert!(!hosts.split_whitespace().any(|word| word == relay));
    assert!(
        hosts
            .split_whitespace()
            .any(|word| word == "laptop.internal")
    );
    fs::write(HOSTS_PATH, old_hosts).expect("fixture restores the earlier managed block");
    integration
        .configure("infraternal0", &snapshot, 0, true)
        .expect("strict refresh repairs the restored block");
    assert_eq!(
        fs::read_to_string(HOSTS_PATH).expect("repaired hosts file"),
        hosts
    );
    let mode = fs::metadata(HOSTS_PATH)
        .expect("fixture file metadata")
        .permissions();
    fs::set_permissions(HOSTS_PATH, fs::Permissions::from_mode(0o666))
        .expect("unsafe fixture mode");
    assert_eq!(
        integration
            .configure("infraternal0", &snapshot, 0, true)
            .expect_err("strict refresh refuses an unsafe hosts file")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    fs::set_permissions(HOSTS_PATH, mode).expect("restore fixture mode");
    assert_native_public_lookup(
        &native,
        &[
            "coordinator.example.org.",
            "laptop.coordinator.example.org.",
        ],
    );
    set_protected_relay_hosts(std::iter::empty::<&str>());
    integration.remove().expect("stop");
    assert!(
        !fs::read_to_string(HOSTS_PATH)
            .expect("clean hosts file")
            .contains("laptop.")
    );
}

/// Serves an ordinary DNS answer on the fixture stub and checks native protected lookup.
#[cfg(feature = "relay")]
fn assert_native_public_lookup(configuration: &[u8], names: &'static [&'static str]) {
    use hickory_proto::{
        op::{Message, OpCode},
        rr::{RData, Record, RecordType},
    };
    use std::{net::UdpSocket, time::Duration};

    let stub = std::str::from_utf8(configuration)
        .expect("fixture configuration")
        .trim()
        .strip_prefix("nameserver ")
        .expect("fixture nameserver");
    assert!(
        matches!(stub, "127.0.0.1" | "127.0.0.53"),
        "fixture loopback only"
    );
    let upstream = UdpSocket::bind((stub, 53)).expect("isolated DNS stub");
    upstream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("bound fixture wait");
    let stub = stub.to_owned();
    let public = Ipv4Addr::new(192, 0, 2, 77);
    let listen = stub.clone();
    let fixture = std::thread::spawn(move || {
        let mut bytes = [0; 4096];
        while let Ok((length, source)) = upstream.recv_from(&mut bytes) {
            let Ok(query) = Message::from_vec(&bytes[..length]) else {
                break;
            };
            let question = query.queries.first().expect("DNS question");
            println!(
                "J1679_NATIVE_STUB={listen} J1679_QUESTION={}",
                question.name()
            );
            assert!(names.contains(&question.name().to_ascii().as_str()));
            let mut reply = Message::response(query.metadata.id, OpCode::Query);
            reply.metadata.recursion_available = true;
            if question.query_type() == RecordType::A {
                reply.answers.push(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::A(public.into()),
                ));
            }
            reply.queries = query.queries;
            upstream
                .send_to(&reply.to_vec().expect("wire answer"), source)
                .expect("send fixture answer");
        }
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    for name in names {
        let answer = runtime.block_on(infraternal_plugin_api::name_lookup::lookup_protected(
            name, 443,
        ));
        assert_eq!(
            answer.expect("native protected lookup"),
            [std::net::SocketAddr::from((public, 443))]
        );
    }
    UdpSocket::bind(("127.0.0.1", 0))
        .expect("fixture stop socket")
        .send_to(b"stop", (stub.as_str(), 53))
        .expect("stop fixture");
    fixture.join().expect("fixture thread");
}
