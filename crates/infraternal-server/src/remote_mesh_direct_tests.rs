//! A client reaches a node's terminal directly over the real mesh, and keeps
//! working while the coordinator is down, also after the node's infraternal agent
//! restarts [D416, contracts/node-service.md], #580.
//!
//! The server's own mesh node and one real host live in two disposable kernel
//! namespaces. The client runs on the server's side, so its source address is a
//! mesh peer of the host. Once the mesh carries the pair, the server's listeners
//! go away for good: everything after that line works without a coordinator.

use super::*;
use infraternal_plugin_remote::{
    node_permission::{self, Grant, Permission, Scope, Subject},
    node_transport::{self, Client},
};

/// The fixture's short private state root (session socket paths stay below the
/// kernel's limit).
const DIRECT_STATE: &str = "/home/kayg/.cache/codex-scratch/mat-direct";
/// The longest one admission or command may take, mesh restore included.
const STEP: Duration = Duration::from_secs(60);

/// Print what the node's namespace shows, for a proof that cannot reach the node.
fn show_node(namespace_pid: u32) {
    for (program, args) in [
        ("ip", ["-br", "addr"].as_slice()),
        ("ss", ["-tlnp"].as_slice()),
        ("ip", ["route"].as_slice()),
    ] {
        let shown = Command::new("nsenter")
            .args(["-t", &namespace_pid.to_string(), "-n", program])
            .args(args)
            .output();
        if let Ok(shown) = shown {
            println!(
                "NODE NAMESPACE {program} {args:?}\n{}",
                String::from_utf8_lossy(&shown.stdout)
            );
        }
    }
}

/// Where and as whom to connect.
struct Door {
    /// The node's namespace, shown when it cannot be reached.
    namespace_pid: u32,
    address: SocketAddr,
    host: Uuid,
    root: X509,
    session: Uuid,
    permission: Vec<u8>,
    key: PKey<openssl::pkey::Private>,
}

impl Door {
    /// Attach to the shell, retrying until the node listens. Returns the client
    /// and its input offset.
    async fn attach(&self) -> (Client, u64) {
        let id = self.session.into_bytes();
        let attach = Frame::AttachTerm {
            session_id: &id,
            last_out_seq: 0,
            last_in_seq: 0,
        };
        tokio::time::timeout(STEP, async {
            loop {
                let admitted = Client::admit(
                    self.address,
                    self.host,
                    std::slice::from_ref(&self.root),
                    &self.permission,
                    &self.key,
                    serde_json::Value::Null,
                    Some(&attach),
                )
                .await;
                if let Ok((mut client, _)) = admitted {
                    loop {
                        if let Frame::Ack { in_seq_acked } = client.receive().await.unwrap() {
                            client
                                .send(&Frame::Credit { bytes: 1 << 20 })
                                .await
                                .unwrap();
                            return (client, in_seq_acked);
                        }
                    }
                }
                // sleep: the node's listener starts when its mesh view applies.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            show_node(self.namespace_pid);
            panic!("the node did not admit a direct connection");
        })
    }
}

/// Run a command in the real shell and wait for its computed output.
async fn command_answers(client: &mut Client, sequence: &mut u64, step: u32) {
    let command = format!("echo direct-{step}-$((6*7))\n");
    let answer = format!("direct-{step}-42");
    client
        .send(&Frame::Input {
            in_seq: *sequence,
            bytes: command.as_bytes(),
        })
        .await
        .unwrap();
    *sequence += command.len() as u64;
    let mut seen = Vec::new();
    tokio::time::timeout(STEP, async {
        while !seen
            .windows(answer.len())
            .any(|window| window == answer.as_bytes())
        {
            let (read, bytes) = match client.receive().await.unwrap() {
                Frame::Output { bytes, .. } | Frame::Snapshot { bytes, .. } => {
                    (bytes.len(), bytes.to_vec())
                }
                _ => continue,
            };
            seen.extend_from_slice(&bytes);
            client
                .send(&Frame::Credit {
                    bytes: u32::try_from(read).unwrap(),
                })
                .await
                .unwrap();
        }
    })
    .await
    .expect("the shell did not answer");
    println!("CHECK direct_command step={step} result=PASS");
}

/// Direct sessions reach the node over the real mesh without the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Run as real root inside disposable network AND mount namespaces, in the local CPUWeight scope."]
// One lifecycle: each check depends on what the earlier ones left running.
async fn direct_sessions_reach_the_node_over_the_real_mesh_without_the_server() {
    if std::env::var("INFRATERNAL_MESH_PROOF").ok().as_deref() != Some("1") {
        return;
    }
    assert_eq!(nix::unistd::Uid::effective().as_raw(), 0);
    for namespace in ["/proc/self/ns/net", "/proc/self/ns/mnt"] {
        assert_ne!(
            std::fs::read_link(namespace).unwrap(),
            std::fs::read_link(namespace.replace("self", "1")).unwrap(),
            "stop: host namespace"
        );
    }
    let scratch = proof_scratch();
    std::fs::create_dir_all(&scratch).unwrap();
    root_fixture_home(&scratch);
    let binary = PathBuf::from(std::env::var_os("INFRATERNAL_MESH_BINARY").unwrap());
    let mut processes = Processes {
        children: Vec::new(),
        shim: None,
        states: Vec::new(),
    };
    let state_scratch = std::env::var_os("INFRATERNAL_MESH_PROOF_STATE")
        .map_or_else(|| PathBuf::from(DIRECT_STATE), PathBuf::from);
    assert!(
        !state_scratch.exists(),
        "stop: fixture state already exists"
    );
    processes.states.push(state_scratch.clone());
    std::fs::create_dir(&state_scratch).unwrap();
    processes.children.push(
        Command::new("unshare")
            .args(["-n", "sleep", "600"])
            .spawn()
            .unwrap(),
    );
    let namespace_pid = processes.children[0].id();
    tokio::time::timeout(Duration::from_secs(2), async {
        while std::fs::read_link(format!("/proc/{namespace_pid}/ns/net")).unwrap()
            == std::fs::read_link("/proc/self/ns/net").unwrap()
        {
            // sleep: wait for the child to enter its own namespace.
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    command("ip", &["link", "set", "lo", "up"]);
    command(
        "ip",
        &[
            "link", "add", "m_srv", "type", "veth", "peer", "name", "m_node",
        ],
    );
    command(
        "ip",
        &["link", "set", "m_node", "netns", &namespace_pid.to_string()],
    );
    command("ip", &["addr", "add", "10.220.0.1/24", "dev", "m_srv"]);
    command("ip", &["link", "set", "m_srv", "up"]);
    namespace(namespace_pid, "ip", &["link", "set", "lo", "up"]);
    namespace(
        namespace_pid,
        "ip",
        &["addr", "add", "10.220.0.2/24", "dev", "m_node"],
    );
    namespace(namespace_pid, "ip", &["link", "set", "m_node", "up"]);

    let (server, host, root, material) = identities();
    let (store, pool, host_id) = root_store(&host, &root).await;
    let hosts = RemoteHosts::default();
    let listeners = RemoteListeners::start(
        "10.220.0.1:7443".parse().unwrap(),
        &server,
        std::slice::from_ref(&root),
        store,
        hosts.clone(),
    )
    .await
    .unwrap();
    let runtime = crate::plugins::compiled(&pool).await.unwrap();
    runtime.set_enabled("mesh", false).await.unwrap();
    let node_state = state_scratch.join("n");
    let (daemon, actor) = local_daemon(&binary, &state_scratch.join("s"));
    processes.children.push(daemon);
    runtime
        .attach_node(Arc::new(crate::node_bridge::NodeBridge {
            id: "server".into(),
            ip: "10.220.0.1".parse().unwrap(),
            server: true,
            server_paths: true,
            actor: actor.clone(),
            authority: None,
            listeners: Some(hosts.clone()),
            peer_routes: None,
        }))
        .await
        .unwrap();
    hosts.bind_plugins(&runtime).await.unwrap();
    let server_mesh: infraternal_plugin_mesh::dataplane::Identity = serde_json::from_slice(
        &actor
            .call("mesh.identity".into(), b"{}".to_vec())
            .await
            .unwrap(),
    )
    .unwrap();
    let inventory = infraternal_plugin_mesh::api::MeshService::new(pool.clone()).dataplane();
    inventory
        .attach(
            "server",
            server_mesh.public_key,
            Some(SocketAddr::new(
                "10.220.0.1".parse().unwrap(),
                server_mesh.port,
            )),
            true,
        )
        .await
        .unwrap();
    firewall(None, 7443, &scratch);
    firewall(Some(namespace_pid), 7443, &scratch);
    // The fixture's node runs a default-drop firewall of another tool, which
    // infraternal never edits (D386). Its administrator opens the session port on
    // the mesh interface, as for any other mesh service.
    namespace(
        namespace_pid,
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "mesh_proof",
            "input",
            "iifname",
            "infraternal0",
            "tcp",
            "dport",
            "7445",
            "accept",
        ],
    );
    let private_pem = zeroize::Zeroizing::new(host.key.private_key_to_pem_pkcs8().unwrap());
    let mut bundle = ClientBundle {
        host_id,
        certificate: String::from_utf8(host.certificate.to_pem().unwrap()).unwrap(),
        private_key: std::str::from_utf8(&private_pem)
            .map_err(|_| "fixture encoding refused")
            .unwrap()
            .to_owned(),
        root: String::from_utf8(root.to_pem().unwrap()).unwrap(),
        endpoint: listeners.local_addr().unwrap(),
        state: node_state,
        binary,
        session: None,
        server_key: server_mesh.public_key,
    };
    let (mut node, session, shim, _timestamps) = node_process(namespace_pid, &bundle).await;
    processes.shim = Some(shim);
    let remote = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(actor) = hosts.actor(host_id).await {
                return actor;
            }
            // sleep: wait for the host's link to be admitted.
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    wait_link(&remote, ServerLinkKind::Fallback).await;
    runtime.set_enabled("mesh", true).await.unwrap();
    wait_link(&remote, ServerLinkKind::Mesh).await;

    let mesh_node = inventory
        .node_for_host(&host_id.to_string())
        .await
        .expect("the host joined the mesh");
    let mesh_address = inventory.config(mesh_node).await.unwrap().addresses.ipv4;
    // The coordinator's last act: one grant key, one permission.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let grant_key = PKey::generate_ed25519().unwrap();
    let instant = i64::try_from(now).unwrap();
    let grant = crate::ca::CertificateAuthority::from_material(material)
        .unwrap()
        .sign_grant_key(&grant_key, instant - 60, instant + 3_600)
        .unwrap();
    let key = PKey::generate_ed25519().unwrap();
    let permission = Permission::new(
        Subject::Person(Uuid::new_v4()),
        host_id,
        Grant::TerminalAttach { session },
        vec![Scope::Read, Scope::Write],
        key.raw_public_key().unwrap().try_into().unwrap(),
        now,
        now + node_permission::MAX_LIFETIME,
    );
    let door = Door {
        namespace_pid,
        address: SocketAddr::new(mesh_address.into(), node_transport::PORT),
        host: host_id,
        root: root.clone(),
        session,
        permission: node_permission::sign(&permission, &grant, &grant_key).unwrap(),
        key,
    };
    let (mut client, mut sequence) = door.attach().await;
    command_answers(&mut client, &mut sequence, 1).await;

    // The coordinator goes away and never returns.
    drop(listeners);
    tokio::time::timeout(STEP, async {
        while remote
            .call("mesh.identity".into(), b"{}".to_vec())
            .await
            .is_ok()
        {
            // sleep: wait until the host's server link is really gone.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the server link survived its listeners");
    println!("CHECK coordinator_down result=PASS");
    command_answers(&mut client, &mut sequence, 2).await;
    drop(client);
    let (mut client, mut sequence) = door.attach().await;
    command_answers(&mut client, &mut sequence, 3).await;
    drop(client);

    // The node's agent restarts with no coordinator: the mesh restores from the
    // node's own state, the listener comes up and the shell is still there.
    node.kill().await.unwrap();
    bundle.session = Some(session);
    let (_node, again, _, _timestamps) = node_process(namespace_pid, &bundle).await;
    assert_eq!(again, session);
    let (mut client, mut sequence) = door.attach().await;
    command_answers(&mut client, &mut sequence, 4).await;
    println!("CHECK agent_restart_without_coordinator result=PASS");
}
