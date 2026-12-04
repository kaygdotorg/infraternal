//! Checks authorized re-enrollment against the migrated coordinator and a live kernel node [164,166], #173.
#![cfg(all(feature = "agent", feature = "server", target_os = "linux"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
use infraternal_plugin_api::AgentPlugin as _;
use infraternal_plugin_mesh::api as mesh_approval_fixture_api;
/// Shared proof for exact removal in this fixture.
#[path = "../fixtures/member_approval.rs"]
mod member_approval;

use infraternal_plugin_mesh::{
    api::MeshService, configuration, firewall::Firewall, node::Node, policy::model::PublicKey,
};
use serde_json::json;
use sqlx::sqlite::SqlitePoolOptions;

const HOST: &str = "00000000-0000-4000-8000-000000000001";

/// Verify that a live test node accepts the new identity after an approved removal.
async fn reenroll(fallback: bool) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!("../../infraternal-server/migrations")
        .run(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES('owner','owner',1,'fixture','owner','Owner')")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,1)")
        .bind(uuid::Uuid::parse_str(HOST).unwrap().as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let service = MeshService::new(pool);
    let store = service.dataplane();
    store
        .attach("server", PublicKey([1; 32]), None, true)
        .await
        .unwrap();
    let mut node = Node::with_firewall(if fallback {
        Firewall::nf_tables()
    } else {
        Firewall::default()
    });
    let identity = node.up().unwrap();
    let (old_id, _) = store
        .attach_named(HOST, identity.public_key, None, false, Some("reenrolled"))
        .await
        .unwrap();
    let old = store.config(old_id).await.unwrap();
    for chunk in configuration::chunks(None, &old).unwrap() {
        node.chunk(chunk).unwrap();
    }
    member_approval::remove_member(&service, "owner", old_id.0, 1_800_000_000)
        .await
        .unwrap();
    assert!(
        store
            .attach(HOST, identity.public_key, None, false)
            .await
            .is_err()
    );
    let enrolled = service
        .execute(
            "owner",
            "mesh.node.enroll",
            &serde_json::to_vec(
                &json!({"name":"reenrolled","public_key":identity.public_key,"host_id":HOST}),
            )
            .unwrap(),
            1_800_000_000,
        )
        .await
        .unwrap();
    let (new_id, _) = store
        .attach(HOST, identity.public_key, None, false)
        .await
        .unwrap();
    assert_eq!(enrolled["node_id"], new_id.0);
    assert_ne!(new_id, old_id);
    let new = store.config(new_id).await.unwrap();
    let chunks = configuration::chunks(None, &new).unwrap();
    let mut unbound = chunks[0].clone();
    unbound.local_key = None;
    assert!(node.chunk(unbound).is_err());
    assert_eq!(node.config(), Some(&old));
    #[cfg(all(feature = "mesh-dns", feature = "test-support"))]
    {
        check_dns_handoff(node, &old, &new, fallback);
    }
    #[cfg(not(all(feature = "mesh-dns", feature = "test-support")))]
    {
        // The coordinator discards its acknowledged source when the old binding
        // disappears and sends this full snapshot. Its unit fixture accepts every
        // snapshot; this fixture uses the same Node::chunk as the shipping plugin.
        let started = std::time::Instant::now();
        let result = chunks
            .into_iter()
            .try_for_each(|chunk| node.chunk(chunk).map(|_| ()));
        let apply_us = started.elapsed().as_micros();
        let retained = node.config().unwrap().node;
        assert!(
            result.is_ok(),
            "authorized re-enrollment refused: old={} new={} retained={} result={result:?}",
            old_id.0,
            new_id.0,
            retained.0
        );
        assert_eq!(retained, new_id);
        #[cfg(feature = "mesh-dns")]
        {
            assert!(dns_answer(&new));
            check_old_dns_sockets_released(old.addresses.ipv4);
            eprintln!(
                "re-enrollment dns old={} new={} apply_us={apply_us} udp_answer=true old_udp_tcp_released=true",
                old.addresses.ipv4, new.addresses.ipv4
            );
        }
        #[cfg(not(feature = "mesh-dns"))]
        eprintln!("re-enrollment apply_us={apply_us}");
        node.down().unwrap();
    }
}

/// Exercises the production action and a failed host handoff while probing both live listeners.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
fn check_dns_handoff(
    node: Node,
    old: &infraternal_plugin_mesh::dataplane::Config,
    new: &infraternal_plugin_mesh::dataplane::Config,
    fallback: bool,
) {
    use infraternal_plugin_mesh::{
        node::{BEFORE_HOST_DNS_UPDATE, BEFORE_TRANSACTION_SAVE},
        node_actions::MeshNodePlugin,
    };
    let notified = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observe = notified.clone();
    let version = new.version;
    let mut plugin = MeshNodePlugin::from_node(node).with_configuration_observer(
        std::sync::Arc::new(move |config, _| {
            if config.is_some_and(|config| config.version == version) {
                observe.store(true, std::sync::atomic::Ordering::Release);
            }
            Ok(())
        }),
    );
    let proxy_update = plugin.proxy_ingress_observer();
    let lock_available = plugin.owner_lock_available();
    let sample_lock = plugin.owner_lock_available();
    let (prior, candidate) = (old.clone(), new.clone());
    let (observations, observed) = std::sync::mpsc::channel();
    let status = plugin
        .concurrent_read("mesh.status", std::sync::Arc::new(|| {}))
        .unwrap();
    let peers = plugin
        .concurrent_read("mesh.peers", std::sync::Arc::new(|| {}))
        .unwrap();
    *BEFORE_TRANSACTION_SAVE.lock().unwrap() = Some(Box::new(move || {
        let requested = std::time::Instant::now();
        let read_version = |read: &infraternal_plugin_api::ConcurrentRead| {
            let reply: serde_json::Value = serde_json::from_slice(&read(b"{}").unwrap()?).unwrap();
            Ok::<_, infraternal_plugin_api::PluginError>(reply["version"].as_u64())
        };
        let status_version = read_version(&status).unwrap();
        let peers_version = read_version(&peers).unwrap();
        eprintln!(
            "dns apply read_pair_us={} status_version={status_version:?} peers_version={peers_version:?}",
            requested.elapsed().as_micros()
        );
        assert_eq!(status_version, Some(prior.version));
        assert_eq!(peers_version, Some(prior.version));
        let unlocked = lock_available();
        let old_answers = dns_answer(&prior);
        let new_answers = dns_answer(&candidate);
        observations
            .send((old_answers, new_answers, unlocked))
            .unwrap();
        Ok(())
    }));
    let (dns_called, dns_entered) = std::sync::mpsc::channel();
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(move || {
        dns_called.send(()).unwrap();
        Err(std::io::Error::other("fixture host resolver failure"))
    }));
    let apply = |plugin: &mut MeshNodePlugin| {
        let mut result = Ok(Vec::new());
        for chunk in configuration::chunks(None, new).unwrap() {
            result = plugin.call("mesh.configure", &serde_json::to_vec(&chunk).unwrap());
            if result.is_err() {
                break;
            }
        }
        result
            .and_then(|body| {
                serde_json::from_slice::<serde_json::Value>(&body)
                    .map_err(|_| infraternal_plugin_api::PluginError::Rejected)
            })
            .is_ok_and(|reply| reply["applied"] == true && reply["dns_pending"] == false)
    };
    let host_route = std::sync::Arc::new(std::sync::Mutex::new(old.addresses.ipv4));
    let stopped = std::sync::atomic::AtomicBool::new(false);
    let (
        early_ack,
        replay_ack,
        apply_us,
        replay_us,
        old_during_failure,
        lock_us,
        probes,
        observed_policy,
        proxy_kept_guard,
    ) = std::thread::scope(|scope| {
        let lock_sample = scope.spawn(|| sample_owner_lock(&stopped, sample_lock));
        let (ready, first) = std::sync::mpsc::channel();
        let route_ref = &host_route;
        let stop_flag = &stopped;
        let dns_sample = scope.spawn(move || sample_dns(stop_flag, route_ref, old, new, &ready));
        first.recv().unwrap();
        let started = std::time::Instant::now();
        let early_ack = apply(&mut plugin);
        dns_entered
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        let apply_us = started.elapsed().as_micros();
        let observed_policy = notified.load(std::sync::atomic::Ordering::Acquire);
        proxy_update(
            infraternal_mesh::proxy_ports::MeshProxyIngress::default(),
            true,
        )
        .unwrap();
        let proxy_kept_guard = dns_delivery_guard(old.addresses.ipv4, fallback);
        eprintln!(
            "dns pending policy_notified={observed_policy} proxy_kept_guard={proxy_kept_guard}"
        );
        let old_during_failure = dns_answer_at(new, old.addresses.ipv4);
        let route = host_route.clone();
        let new_address = new.addresses.ipv4;
        *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(move || {
            *route.lock().unwrap() = new_address;
            Ok(())
        }));
        let replay_started = std::time::Instant::now();
        let replay_ack = loop {
            if apply(&mut plugin) {
                break true;
            }
            if replay_started.elapsed() > std::time::Duration::from_secs(3) {
                break false;
            }
            // sleep: allow the resolver worker to finish before checking the pending reply again.
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        let replay_us = replay_started.elapsed().as_micros();
        stopped.store(true, std::sync::atomic::Ordering::Release);
        (
            early_ack,
            replay_ack,
            apply_us,
            replay_us,
            old_during_failure,
            lock_sample.join().unwrap(),
            dns_sample.join().unwrap(),
            observed_policy,
            proxy_kept_guard,
        )
    });
    let (old_during_save, new_during_save, unlocked) = observed.recv().unwrap();
    let new_after_replay = *host_route.lock().unwrap() == new.addresses.ipv4 && dns_answer(new);
    eprintln!(
        "dns handoff apply_us={apply_us} replay_us={replay_us} sampled_lock_busy_us={lock_us} queries={} failed_queries={} max_reply_gap_us={} old_during_save={old_during_save} new_during_save={new_during_save} lock_available={unlocked} early_ack={early_ack} old_during_failure={old_during_failure} replay_ack={replay_ack}",
        probes.0, probes.1, probes.2
    );
    if replay_ack {
        check_old_dns_sockets_released(old.addresses.ipv4);
    }
    plugin.call("mesh.down", b"{}").unwrap();
    assert!(
        old_during_save
            && new_during_save
            && unlocked
            && !early_ack
            && old_during_failure
            && replay_ack
            && new_after_replay
            && observed_policy
            && proxy_kept_guard
            && probes.1 == 0,
        "expected overlapping DNS, a free owner lock, and successful replay after an unacknowledged failure"
    );
}

/// Reads the underlay delivery drop for the old address from the live firewall.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
fn dns_delivery_guard(address: std::net::Ipv4Addr, fallback: bool) -> bool {
    let output = if fallback {
        std::process::Command::new("/usr/sbin/iptables-nft")
            .args(["-t", "raw", "-S"])
            .output()
    } else {
        std::process::Command::new("nft")
            .args(["list", "ruleset"])
            .output()
    }
    .unwrap();
    assert!(output.status.success());
    let address = address.to_string();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .any(|line| line.contains(&address) && (line.contains("drop") || line.contains("DROP")))
}

/// Samples the longest period that a request could not acquire the owner mutex.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
fn sample_owner_lock(
    stopped: &std::sync::atomic::AtomicBool,
    available: impl Fn() -> bool,
) -> u128 {
    use std::{
        sync::atomic::Ordering,
        time::{Duration, Instant},
    };
    let mut busy = None;
    let mut longest = 0;
    while !stopped.load(Ordering::Acquire) {
        if available() {
            if let Some(since) = busy.take() {
                longest = longest.max(Instant::now().duration_since(since).as_micros());
            }
        } else if busy.is_none() {
            busy = Some(Instant::now());
        }
        // sleep: sample contention without keeping a core busy during the transaction.
        std::thread::sleep(Duration::from_micros(100));
    }
    busy.map_or(longest, |since| longest.max(since.elapsed().as_micros()))
}

/// Sends real DNS queries through the fixture's selected host forwarding address.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
fn sample_dns(
    stopped: &std::sync::atomic::AtomicBool,
    route: &std::sync::Mutex<std::net::Ipv4Addr>,
    old: &infraternal_plugin_mesh::dataplane::Config,
    new: &infraternal_plugin_mesh::dataplane::Config,
    ready: &std::sync::mpsc::Sender<()>,
) -> (usize, usize, u128) {
    use std::{
        sync::atomic::Ordering,
        time::{Duration, Instant},
    };
    let (mut count, mut failures, mut longest) = (0, 0, 0);
    let mut previous_reply = Instant::now();
    while !stopped.load(Ordering::Acquire) {
        let answer = {
            // This fixture changes the forwarding address between in-flight queries.
            let current = route.lock().unwrap();
            old.name
                .as_deref()
                .and_then(|name| dns_query(name, *current))
        };
        count += 1;
        if answer.is_some_and(|ip| ip == old.addresses.ipv4 || ip == new.addresses.ipv4) {
            let now = Instant::now();
            longest = longest.max(now.duration_since(previous_reply).as_micros());
            previous_reply = now;
        } else {
            failures += 1;
        }
        if count == 1 {
            ready.send(()).unwrap();
        }
        // sleep: probe the fixture at one-millisecond intervals throughout the cutover.
        std::thread::sleep(Duration::from_millis(1));
    }
    (
        count,
        failures,
        longest.max(previous_reply.elapsed().as_micros()),
    )
}

/// Queries the new listener for its own name, as a local host resolver would.
#[cfg(feature = "mesh-dns")]
fn dns_answer(config: &infraternal_plugin_mesh::dataplane::Config) -> bool {
    dns_answer_at(config, config.addresses.ipv4)
}

/// Asks a specific listener for the configured name and checks the address in the reply.
#[cfg(feature = "mesh-dns")]
fn dns_answer_at(
    config: &infraternal_plugin_mesh::dataplane::Config,
    address: std::net::Ipv4Addr,
) -> bool {
    config
        .name
        .as_deref()
        .and_then(|name| dns_query(name, address))
        == Some(config.addresses.ipv4)
}

/// Returns the IPv4 answer served for one name by the given listener.
#[cfg(feature = "mesh-dns")]
fn dns_query(name: &str, address: std::net::Ipv4Addr) -> Option<std::net::Ipv4Addr> {
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType},
    };
    use std::{net::UdpSocket, time::Duration};

    let name = Name::from_ascii(format!("{name}.internal.")).unwrap();
    let mut query = Message::query();
    query.add_query(Query::query(name, RecordType::A));
    let socket = UdpSocket::bind((address, 0)).ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    socket
        .connect((address, infraternal_plugin_mesh::dns::DNS_PORT))
        .ok()?;
    socket.send(&query.to_vec().unwrap()).ok()?;
    let mut reply = [0; 512];
    let length = socket.recv(&mut reply).ok()?;
    Message::from_vec(&reply[..length])
        .unwrap()
        .answers
        .iter()
        .find_map(|record| {
            if let RData::A(address) = &record.data {
                Some(address.0)
            } else {
                None
            }
        })
}

/// Temporarily makes the retired address local in this fixture to prove both sockets were closed.
#[cfg(feature = "mesh-dns")]
fn check_old_dns_sockets_released(address: std::net::Ipv4Addr) {
    use std::{
        io::ErrorKind,
        net::{TcpListener, UdpSocket},
        process::Command,
    };

    assert_eq!(
        UdpSocket::bind((address, 0)).unwrap_err().kind(),
        ErrorKind::AddrNotAvailable
    );
    let host = format!("{address}/32");
    let change_alias = |operation| {
        assert!(
            Command::new("ip")
                .args(["addr", operation, &host, "dev", "lo"])
                .status()
                .unwrap()
                .success()
        );
    };
    change_alias("add");
    let endpoint = (address, infraternal_plugin_mesh::dns::DNS_PORT);
    let udp = UdpSocket::bind(endpoint);
    let tcp = TcpListener::bind(endpoint);
    change_alias("del");
    assert!(udp.is_ok(), "{udp:?}");
    assert!(tcp.is_ok(), "{tcp:?}");
}

/// Runs the live re-enrollment with nft.
#[tokio::test]
#[ignore = "Run in a disposable user/network namespace, #173."]
async fn nft_authorized_reenrollment_reaches_the_live_node() {
    reenroll(false).await;
}

/// Runs the live re-enrollment with the `nf_tables` frontend.
#[tokio::test]
#[ignore = "Run in a disposable user/network namespace, #173."]
async fn nf_tables_authorized_reenrollment_reaches_the_live_node() {
    reenroll(true).await;
}

/// Builds a bound full snapshot for the restart fixture without a coordinator process.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
fn restart_snapshot(id: u8, local_key: PublicKey) -> infraternal_plugin_mesh::dataplane::Chunk {
    serde_json::from_value(json!({
        "local_key": local_key,
        "node": id,
        "name": "reenrolled",
        "dns_suffix": "internal",
        "version": id,
        "index": 0,
        "last": true,
        "addresses": {"ipv4": format!("10.254.0.{id}"), "ipv6": format!("fd01::{id}")},
        "default_policy": "Deny",
        "upserted": {},
        "removed": []
    }))
    .unwrap()
}

/// Changes the split-only suffix in the real dnsmasq fixture to require a reload.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
fn fixture_restart_snapshot(id: u8, key: PublicKey) -> infraternal_plugin_mesh::dataplane::Chunk {
    let mut snapshot = restart_snapshot(id, key);
    "mesh.home.arpa".clone_into(&mut snapshot.dns_suffix);
    snapshot
}

/// Stops between the durable commit and resolver update in the parent's isolated namespace.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
#[test]
fn dns_handoff_restart_child() {
    use infraternal_plugin_mesh::node::{BEFORE_HOST_DNS_UPDATE, EngineKind};
    let Ok(state) = std::env::var("J1743_DNS_RESTART_STATE") else {
        return;
    };
    let mut node =
        Node::restore_with_engine(std::path::Path::new(&state), EngineKind::GotaTun).unwrap();
    let identity = node.up().unwrap();
    assert!(
        node.chunk(restart_snapshot(2, identity.public_key))
            .unwrap()
    );
    if std::env::var_os("J1743_DNS_RESTART_WAIT").is_some() {
        // Wait for the parent to observe the real stub before allowing the crash.
        use std::io::Read;
        let mut trigger = [0];
        std::io::stdin().lock().read_exact(&mut trigger).unwrap();
        assert_eq!(trigger, [1]);
    }
    let seam = if std::env::var("J1743_DNS_RESOLVER").as_deref() == Ok("networkmanager") {
        &infraternal_plugin_mesh::node::BEFORE_NM_DNS_RELOAD
    } else {
        &BEFORE_HOST_DNS_UPDATE
    };
    *seam.lock().unwrap() = Some(Box::new(|| std::process::exit(53)));
    let mut snapshot = fixture_restart_snapshot(3, identity.public_key);
    if std::env::var_os("J1802_LAZY_PEER").is_some() {
        let peer = infraternal_plugin_mesh::policy::model::NodeId(9);
        snapshot.upserted.insert(peer, serde_json::from_value(json!({
            "peer": {"key": PublicKey([9; 32]), "addresses": {"ipv4": "10.254.0.9", "ipv6": "fd01::9"},
                "endpoint": null},
            "inbound": "All", "outbound": "All"
        })).unwrap());
        snapshot.peer_names.insert(peer, "withdrawn".to_owned());
    }
    let _ = node.chunk(snapshot);
    panic!("candidate never reached the host DNS update");
}

/// A crash after save must keep the old route usable and withhold replay's acknowledgment.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
#[test]
#[ignore = "Run in a disposable user/network namespace, #761."]
fn dns_handoff_restart_cannot_ack_a_failed_update() {
    use infraternal_plugin_mesh::node::{BEFORE_HOST_DNS_UPDATE, EngineKind};
    use std::{io, os::unix::fs::DirBuilderExt, path::Path, process::Command};
    let state = Path::new("/run/j1743-restart");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(state)
        .unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "dns_handoff_restart_child", "--nocapture"])
        .env("J1743_DNS_RESTART_STATE", state)
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(53));
    let fail = || Box::new(|| Err(io::Error::other("fixture resolver still unavailable")));
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(fail());
    let mut node = Node::restore_with_engine(state, EngineKind::GotaTun).unwrap();
    let key = node.config().unwrap().local_key.unwrap();
    let replay = fixture_restart_snapshot(3, key);
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(fail());
    let early_ack = matches!(node.chunk(replay.clone()), Ok(true));
    let old_still_answers = dns_query("reenrolled", [10, 254, 0, 2].into()).is_some();
    eprintln!("restart early_ack={early_ack} old_still_answers={old_still_answers}");
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(|| Ok(())));
    let recovered = matches!(node.chunk(replay), Ok(true));
    node.down().unwrap();
    assert!(!early_ack && old_still_answers && recovered);
}

/// A failed DNS switch must not keep a revoked peer or an alias that gained a new owner.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
#[test]
#[ignore = "Run in a disposable user/network namespace, #761."]
fn pending_dns_does_not_delay_newer_revocations() {
    use infraternal_plugin_mesh::node::{BEFORE_HOST_DNS_UPDATE, BEFORE_TRANSACTION_SAVE};
    use std::{io, net::UdpSocket};
    let peer = |id| {
        serde_json::from_value(json!({
            "peer": {
                "key": PublicKey([id; 32]),
                "addresses": {"ipv4": format!("10.254.0.{id}"), "ipv6": format!("fd01::{id}")},
                "endpoint": null
            },
            "inbound": "All",
            "outbound": "All"
        }))
        .unwrap()
    };
    let revoked = infraternal_plugin_mesh::policy::model::NodeId(9);
    let reassigned = infraternal_plugin_mesh::policy::model::NodeId(10);
    let mut node = Node::default();
    let key = node.up().unwrap().public_key;
    let mut old = restart_snapshot(2, key);
    old.upserted.insert(revoked, peer(9));
    old.peer_names.insert(revoked, "revoked".to_owned());
    assert!(node.chunk(old).unwrap());
    let mut first = restart_snapshot(3, key);
    first.upserted.insert(revoked, peer(9));
    first.peer_names.insert(revoked, "revoked".to_owned());
    let fail = || Box::new(|| Err(io::Error::other("fixture DNS update failed")));
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(fail());
    assert!(node.chunk(first).is_err());
    assert!(dns_query("reenrolled", [10, 254, 0, 2].into()).is_some());

    let mut stale = restart_snapshot(3, key);
    stale.version = 4;
    *BEFORE_TRANSACTION_SAVE.lock().unwrap() = Some(Box::new(|| {
        assert_eq!(dns_query("revoked", [10, 254, 0, 3].into()), None);
        Err(io::Error::other("fixture rejected the first save"))
    }));
    assert!(node.chunk(stale).is_err());
    assert_eq!(
        dns_query("revoked", [10, 254, 0, 3].into()),
        Some([10, 254, 0, 9].into())
    );

    // The newer binding moves again, revokes the prior peer and reuses the alias.
    let mut next = restart_snapshot(4, key);
    let mut new_owner: infraternal_plugin_mesh::dataplane::PeerPolicy = peer(10);
    new_owner.peer.addresses.ipv4 = [10, 254, 0, 2].into();
    next.upserted.insert(reassigned, new_owner);
    *BEFORE_TRANSACTION_SAVE.lock().unwrap() = Some(Box::new(|| {
        Err(io::Error::other("fixture snapshot save failed"))
    }));
    assert!(node.chunk(next.clone()).is_err());
    assert_eq!(node.config().unwrap().version, 3);
    assert_eq!(
        dns_query("revoked", [10, 254, 0, 2].into()),
        Some([10, 254, 0, 9].into())
    );

    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(fail());
    assert!(node.chunk(next.clone()).is_err());
    let applied = node.config().unwrap();
    assert_eq!(applied.version, 4);
    assert!(!applied.peers.contains_key(&revoked));
    assert!(!applied.peers.contains_key(&reassigned));
    let alias = std::net::Ipv4Addr::new(10, 254, 0, 2);
    assert!(UdpSocket::bind((alias, 0)).is_ok());
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(fail());
    assert!(
        node.chunk(next.clone()).is_err(),
        "replay lost the DNS obligation"
    );
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(|| {
        // The contained fixture has no native resolver. Cover both the
        // withdrawal proof and the new name publication.
        *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(|| Ok(())));
        Ok(())
    }));
    assert!(node.chunk(next).unwrap());
    assert!(node.config().unwrap().peers.contains_key(&reassigned));
    assert_eq!(
        UdpSocket::bind((alias, 0)).unwrap_err().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    node.down().unwrap();
}

/// A lazy plugin restore makes revoked policy available while its first DNS call is held.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
#[test]
#[ignore = "Run in a disposable user/network namespace, #761."]
fn lazy_restore_does_not_join_dns_before_policy() {
    use infraternal_plugin_mesh::{node::BEFORE_HOST_DNS_UPDATE, node_actions::MeshNodePlugin};
    use std::{
        os::unix::fs::DirBuilderExt, path::Path, process::Command, sync::mpsc, time::Duration,
    };
    let state = Path::new("/run/j1743-lazy-restart");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(state)
        .unwrap();
    let stopped = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "dns_handoff_restart_child", "--nocapture"])
        .env("J1743_DNS_RESTART_STATE", state)
        .env("J1802_LAZY_PEER", "1")
        .status()
        .unwrap();
    assert_eq!(stopped.code(), Some(53));
    let (entered, running) = mpsc::channel();
    let (release, held) = mpsc::channel();
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = held.recv_timeout(Duration::from_secs(10));
        Err(std::io::Error::other("fixture host resolver failed"))
    }));
    let (report, reports) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut plugin = MeshNodePlugin::new(state);
        let reply = plugin.call("mesh.status", b"{}").unwrap();
        let status: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        let key = serde_json::from_value(status["public_key"].clone()).unwrap();
        let mut revoke = fixture_restart_snapshot(3, key);
        revoke.version = 4;
        let reply = plugin
            .call("mesh.configure", &serde_json::to_vec(&revoke).unwrap())
            .unwrap();
        let result: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(dns_query("withdrawn", [10, 254, 0, 3].into()), None);
        let _ = report.send(result);
        plugin.call("mesh.down", b"{}").unwrap();
    });
    running.recv_timeout(Duration::from_secs(3)).unwrap();
    let start = std::time::Instant::now();
    let result = reports.recv_timeout(Duration::from_secs(1));
    eprintln!(
        "lazy_restore_replied_while_dns_held_us={}",
        start.elapsed().as_micros()
    );
    let _ = release.send(());
    worker.join().unwrap();
    let reply = result.expect("lazy restore waited for DNS");
    assert_eq!(reply["version"], 4);
    assert_eq!(reply["applied"], true);
}

/// Drives the actual local stub while a private resolver process uses the mesh listeners.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
#[path = "reenrollment/host_resolver.rs"]
mod host_resolver;

/// A running and unconfirmed DNS call must not postpone the next policy reply.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
#[test]
#[ignore = "Needs a disposable network namespace and its owned mesh link."]
fn running_dns_does_not_hold_the_policy_worker() {
    use infraternal_plugin_mesh::{node::BEFORE_HOST_DNS_UPDATE, node_actions::MeshNodePlugin};
    use std::{sync::mpsc, time::Duration};

    let mut node = Node::default();
    let key = node.up().unwrap().public_key;
    let peer = infraternal_plugin_mesh::policy::model::NodeId(9);
    let mut first = restart_snapshot(2, key);
    first.upserted.insert(
        peer,
        serde_json::from_value(json!({
            "peer": {
                "key": PublicKey([9; 32]),
                "addresses": {"ipv4": "10.254.0.9", "ipv6": "fd01::9"},
                "endpoint": null
            },
            "inbound": "All",
            "outbound": "All"
        }))
        .unwrap(),
    );
    assert!(node.chunk(first.clone()).unwrap());
    let mut update = restart_snapshot(3, key);
    update.upserted = first.upserted;
    let revoke = restart_snapshot(4, key);
    let (running, entered) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(move || {
        running.send(()).unwrap();
        let _ = wait.recv_timeout(Duration::from_secs(10));
        Ok(())
    }));
    let (replies, read) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut plugin = MeshNodePlugin::from_node(node);
        for request in [update, revoke] {
            let reply = plugin
                .call("mesh.configure", &serde_json::to_vec(&request).unwrap())
                .ok()
                .and_then(|reply| serde_json::from_slice::<serde_json::Value>(&reply).ok());
            let _ = replies.send(reply);
        }
        plugin.call("mesh.down", b"{}").unwrap();
    });
    entered.recv_timeout(Duration::from_secs(3)).unwrap();
    let started = std::time::Instant::now();
    let first = read.recv_timeout(Duration::from_secs(1));
    let second = read.recv_timeout(Duration::from_secs(1));
    eprintln!(
        "revocation_replied_while_dns_held_us={}",
        started.elapsed().as_micros()
    );
    let _ = release.send(());
    worker.join().unwrap();
    for (reply, version) in [(first, 3), (second, 4)] {
        let reply = reply
            .expect("packet-policy reply waited for the DNS worker")
            .unwrap();
        assert_eq!(reply["applied"], true);
        assert_eq!(reply["version"], version);
        assert_eq!(reply["dns_pending"], true);
    }
}

/// Changing only the suffix leaves confirmation pending when the host update fails.
#[cfg(all(feature = "mesh-dns", feature = "test-support"))]
#[test]
#[ignore = "Needs a disposable network namespace and its owned mesh link."]
fn suffix_only_dns_failure_remains_pending_on_replay() {
    use infraternal_plugin_mesh::node::BEFORE_HOST_DNS_UPDATE;
    use std::io;

    let mut node = Node::default();
    let key = node.up().unwrap().public_key;
    assert!(node.chunk(restart_snapshot(2, key)).unwrap());
    let mut change = restart_snapshot(2, key);
    change.version = 3;
    "mesh.home.arpa".clone_into(&mut change.dns_suffix);
    for _ in 0..2 {
        *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(|| {
            Err(io::Error::other("fixture DNS update failed"))
        }));
        assert!(node.chunk(change.clone()).is_err());
        assert_eq!(node.config().unwrap().version, change.version);
    }
    *BEFORE_HOST_DNS_UPDATE.lock().unwrap() = Some(Box::new(|| Ok(())));
    assert!(node.chunk(change).unwrap());
    node.down().unwrap();
}
