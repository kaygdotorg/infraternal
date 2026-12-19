//! Checks the owner-only mesh SSH settings and the snapshot each node receives.
use super::*;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

/// The owner with the setup defaults, a second person, and live sessions for both.
async fn fixture() -> MeshSshPlugin {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(":memory:")
                .foreign_keys(true),
        )
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    for (id, owner) in [("kayg", 1), ("bob", 0)] {
        sqlx::query("INSERT INTO users(id,username,owner,recovery_hash) VALUES (?,?,?,'t')")
            .bind(id)
            .bind(id)
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,?,'d',unixepoch()+60,unixepoch(),1)")
            .bind(format!("{id}-token"))
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let mut connection = pool.acquire().await.unwrap();
    login_access::add_owner_defaults(&mut connection, "kayg")
        .await
        .unwrap();
    drop(connection);
    MeshSshPlugin::new(pool, None, None)
}

/// Create a Mesh SSH plugin backed by the supplied signing authority.
async fn fixture_with_ca(ca: Arc<dyn CaKeySource>) -> MeshSshPlugin {
    let plugin = fixture().await;
    MeshSshPlugin::new(plugin.pool.clone(), Some(ca), None)
}

/// Test node whose process-owned host key can change while its channel remains alive.
struct RestartableNode {
    id: String,
    host_key: std::sync::RwLock<PublicKey>,
    host_key_requests: std::sync::atomic::AtomicUsize,
    configurations: tokio::sync::Mutex<Vec<serde_json::Value>>,
    configured: tokio::sync::Notify,
    /// Every action the worker called, in order, with its decoded input.
    calls: std::sync::Mutex<Vec<(String, serde_json::Value)>>,
    changes: tokio::sync::watch::Sender<()>,
    restarts: tokio::sync::watch::Sender<()>,
}

impl RestartableNode {
    /// Create a host channel whose process-owned key can be replaced after reconnect.
    fn new(id: String, host_key: PublicKey) -> Self {
        Self {
            id,
            host_key: std::sync::RwLock::new(host_key),
            host_key_requests: std::sync::atomic::AtomicUsize::new(0),
            configurations: tokio::sync::Mutex::new(Vec::new()),
            configured: tokio::sync::Notify::new(),
            calls: std::sync::Mutex::new(Vec::new()),
            changes: tokio::sync::watch::Sender::new(()),
            restarts: tokio::sync::watch::Sender::new(()),
        }
    }

    /// Wait until the SSH worker has sent the requested number of configurations.
    async fn wait_configurations(&self, count: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if self.configurations.lock().await.len() >= count {
                    return;
                }
                self.configured.notified().await;
            }
        })
        .await
        .expect("Mesh SSH worker did not configure the node");
    }
}

impl infraternal_plugin_api::node_channel::NodeChannel for RestartableNode {
    fn id(&self) -> &str {
        &self.id
    }

    fn observed_ip(&self) -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    fn is_relay_host(&self) -> bool {
        false
    }

    fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.changes.subscribe()
    }

    fn agent_restarts(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        Some(self.restarts.subscribe())
    }

    fn call(
        &self,
        action: &str,
        input: Vec<u8>,
    ) -> infraternal_plugin_api::PluginOperation<'_, Vec<u8>> {
        let action = action.to_owned();
        self.calls.lock().unwrap().push((
            action.clone(),
            serde_json::from_slice(&input).unwrap_or(serde_json::Value::Null),
        ));
        Box::pin(async move {
            match action.as_str() {
                "mesh-ssh-node.person_key" => {
                    let key = host_key_fixture(41)
                        .to_openssh()
                        .map_err(|_| "encode key failed")?;
                    serde_json::to_vec(&json!({ "public_key": key })).map_err(|_| "encode failed")
                }
                "mesh-ssh-node.host_key" => {
                    self.host_key_requests
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let key = self
                        .host_key
                        .read()
                        .unwrap()
                        .to_openssh()
                        .map_err(|_| "encode key failed")?;
                    serde_json::to_vec(&json!({ "host_key": key })).map_err(|_| "encode failed")
                }
                "mesh-ssh-node.configure" => {
                    let config = serde_json::from_slice(&input).map_err(|_| "decode failed")?;
                    self.configurations.lock().await.push(config);
                    self.configured.notify_one();
                    Ok(br"{}".to_vec())
                }
                _ => Ok(br"{}".to_vec()),
            }
        })
    }
}

/// Decode an Ed25519 public key fixture using the same parser as the worker.
fn host_key_fixture(subject: u8) -> PublicKey {
    use base64::Engine;
    let mut wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    wire.extend([subject; 32]);
    let body = base64::engine::general_purpose::STANDARD.encode(wire);
    PublicKey::from_openssh(&format!("ssh-ed25519 {body}")).unwrap()
}

/// The owner's host for the server's own computer, carrying the server agent mark (#901): its
/// infraternal agent is the mesh's server node and serves mesh SSH there (#1116).
const SERVER_DEVICE: &str = "5e7e0000-0000-4000-8000-000000000001";

/// Add [`SERVER_DEVICE`] as the owner's host and give it the server agent mark.
async fn mark_server_device(pool: &sqlx::SqlitePool) {
    let host = uuid::Uuid::parse_str(SERVER_DEVICE).unwrap();
    sqlx::query("INSERT OR IGNORE INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'kayg','rootful',0,1)")
        .bind(host.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE server_settings SET server_agent_host_id=? WHERE id=1")
        .bind(host.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
}

/// The server's own device gets a new certificate for its restarted infraternal agent's process
/// key (#1116: that device, not the embedded child, serves mesh SSH on the server's computer).
#[tokio::test]
async fn server_device_restart_recertifies_the_new_host_key() {
    let plugin = fixture_with_ca(Arc::new(crate::ca::tests::source(true))).await;
    mark_server_device(&plugin.pool).await;
    // The mesh snapshot needs its coordinator node: the server's own device.
    let (coordinator, _) = plugin
        .store
        .attach_named(
            SERVER_DEVICE,
            infraternal_plugin_mesh::policy::model::PublicKey([8; 32]),
            None,
            false,
            None,
        )
        .await
        .unwrap();
    let config = plugin.store.config(coordinator).await.unwrap();
    let mut expected_principals = Vec::new();
    if let Some(exposure) = config.exposure {
        expected_principals.push(format!("{}.{}", exposure.machine_name, exposure.dns_suffix));
        expected_principals.push(exposure.machine_name);
    }
    expected_principals.extend([
        config.addresses.ipv4.to_string(),
        config.addresses.ipv6.to_string(),
    ]);
    let old_host_key = host_key_fixture(17);
    sqlx::query("INSERT INTO mesh_ssh_hosts(host, enabled) VALUES (?, 1)")
        .bind(SERVER_DEVICE)
        .execute(&plugin.pool)
        .await
        .unwrap();

    let node = Arc::new(RestartableNode::new(
        SERVER_DEVICE.to_owned(),
        old_host_key.clone(),
    ));
    let task = tokio::spawn(plugin.node_connected(node.clone()).unwrap());
    node.wait_configurations(1).await;

    let new_host_key = host_key_fixture(29);
    *node.host_key.write().unwrap() = new_host_key.clone();
    node.restarts.send_replace(());
    node.wait_configurations(2).await;

    let configurations = node.configurations.lock().await;
    let previous = Certificate::from_openssh(
        configurations[0]["host_certificate"]
            .as_str()
            .expect("initial configuration has a host certificate"),
    )
    .expect("initial certificate parses");
    let certificate = Certificate::from_openssh(
        configurations[1]["host_certificate"]
            .as_str()
            .expect("restart has a host certificate"),
    )
    .expect("restart certificate parses");
    assert_eq!(previous.public_key(), old_host_key.key_data());
    expected_principals.sort();
    let mut previous_principals = previous.valid_principals().to_vec();
    previous_principals.sort();
    let mut replacement_principals = certificate.valid_principals().to_vec();
    replacement_principals.sort();
    assert_eq!(previous_principals, expected_principals);
    assert_eq!(replacement_principals, expected_principals);
    assert_eq!(certificate.public_key(), new_host_key.key_data());
    assert_ne!(certificate.public_key(), previous.public_key());
    assert_eq!(
        node.host_key_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the restarted host key is fetched and certified"
    );
    task.abort();
}

/// Only the owner changes settings.
#[tokio::test]
async fn only_the_owner_changes_settings() {
    let plugin = fixture().await;
    let input = br#"{"host":"server","enabled":true}"#;
    assert_eq!(
        plugin
            .call(
                "bob",
                "bob-token",
                &AdminWindow::default(),
                "mesh-ssh.set",
                input
            )
            .await,
        Err(REFUSED)
    );
    assert_eq!(
        plugin
            .call(
                "kayg",
                "wrong-token",
                &AdminWindow::default(),
                "mesh-ssh.set",
                input
            )
            .await,
        Err(REFUSED)
    );
    let changes = plugin.changes.subscribe();
    plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.set",
            input,
        )
        .await
        .unwrap();
    assert!(changes.has_changed().unwrap());
    assert!(plugin.enabled("server").await);
    assert!(!plugin.enabled("00000000-0000-0000-0000-000000000001").await);
}

/// #1116: the mesh SSH switch set for `server` does not turn mesh SSH on for the server's own
/// device: it never served anything on an unprivileged server, so carrying it over would open a
/// listener nobody asked that device for. The device has its own switch like any device.
#[tokio::test]
async fn the_server_switch_does_not_reach_the_servers_own_device() {
    let plugin = fixture().await;
    mark_server_device(&plugin.pool).await;
    sqlx::query("INSERT INTO mesh_ssh_hosts(host, enabled) VALUES ('server', 1)")
        .execute(&plugin.pool)
        .await
        .unwrap();
    assert!(!plugin.enabled(SERVER_DEVICE).await);
}

/// Read the selector's impact as the same browser session that will remove it.
async fn login_removal_input(plugin: &MeshSshPlugin, id: &Value) -> Value {
    let mesh = infraternal_plugin_mesh::api::MeshService::new(plugin.pool.clone())
        .with_review_session("kayg-token".into());
    let preview = mesh
        .execute(
            "kayg",
            "mesh.rule.preview",
            &serde_json::to_vec(&json!({"change":{"operation":"login_remove","id":id}})).unwrap(),
            0,
        )
        .await
        .unwrap();
    assert!(preview["review"].is_string());
    json!({"id":id,"review":preview["review"]})
}

/// Rules are listed added and removed.
#[tokio::test]
async fn rules_are_listed_added_and_removed() {
    let plugin = fixture().await;
    let added = plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.login-rule-add",
            br#"{"subject":"bob","account_kind":"named","account":"deploy","host":"server"}"#,
        )
        .await
        .unwrap();
    let listed = plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.login-rules",
            b"{}",
        )
        .await
        .unwrap();
    let rules = listed["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[2]["account"], "deploy");
    assert_eq!(rules[2]["host"], "server");
    assert!(
        login_access::grant(&plugin.pool, "bob", None)
            .await
            .unwrap()
            .accounts
            .contains("deploy")
    );
    let removed = plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.login-rule-remove",
            serde_json::to_vec(&login_removal_input(&plugin, &added["id"]).await)
                .unwrap()
                .as_slice(),
        )
        .await
        .unwrap();
    assert_eq!(removed["removed"], true);
    // A rule that would read wider than written is refused by the schema.
    assert!(
        plugin
            .call(
                "kayg",
                "kayg-token",
                &AdminWindow::default(),
                "mesh-ssh.login-rule-add",
                br#"{"subject":"bob","account_kind":"any","account":"root","host":null}"#,
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .call(
                "kayg",
                "kayg-token",
                &AdminWindow::default(),
                "mesh-ssh.login-rule-add",
                br#"{"subject":"bob","account_kind":"named","account":"x","host":"not-a-host"}"#,
            )
            .await
            .is_err()
    );
}

/// Snapshot carries valid certificates and grants with a rising sequence.
#[tokio::test]
async fn snapshot_carries_valid_certificates_and_grants_with_a_rising_sequence() {
    let plugin = fixture().await;
    for (digest, valid_before) in [([1_u8; 32], now() + 3600), ([2; 32], now() - 1)] {
        sqlx::query("INSERT INTO mesh_ssh_certificates(digest,person,host,source_node,source_address,valid_before) VALUES (?, 'kayg', 'server', 7, '10.254.0.7', ?)")
            .bind(digest.as_slice())
            .bind(i64::try_from(valid_before).unwrap())
            .execute(&plugin.pool)
            .await
            .unwrap();
    }
    let first = plugin.snapshot(9, [3; 32], None).await.unwrap();
    let second = plugin.snapshot(9, [3; 32], None).await.unwrap();
    assert!(second.sequence > first.sequence);
    assert_eq!(first.node, 9);
    assert_eq!(first.certificates.len(), 1);
    assert_eq!(first.certificates[0].digest, [1; 32]);
    assert_eq!(
        first.certificates[0].source_address,
        "10.254.0.7".parse::<IpAddr>().unwrap()
    );
    // The owner has the starter rule; bob has nothing on the server's host.
    assert!(first.grants["kayg"].any_account);
    assert!(!first.grants.contains_key("bob"));
}

/// The sequence keeps rising across a server restart.
#[tokio::test]
async fn the_sequence_keeps_rising_across_a_server_restart() {
    // J181 M1: a restarted server must not push below what nodes hold.
    let plugin = fixture().await;
    let before = plugin.snapshot(9, [3; 32], None).await.unwrap().sequence;
    let restarted = MeshSshPlugin::new(plugin.pool.clone(), None, None);
    let after = restarted.snapshot(9, [3; 32], None).await.unwrap().sequence;
    assert!(after > before);
    let clock = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    assert!(after + 60_000 >= clock, "never far below the clock");
}

/// Insert a remote host added by the owner with this mode and uid.
async fn remote(plugin: &MeshSshPlugin, mode: &str, uid: i64) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'kayg',?,?,unixepoch())")
        .bind(id.as_bytes().as_slice())
        .bind(mode)
        .bind(uid)
        .execute(&plugin.pool)
        .await
        .unwrap();
    id
}

/// Only the account a rootless host runs as acts as the person; a rootful
/// host names no account.
#[tokio::test]
async fn only_the_account_used_to_add_the_machine_acts_as_the_person() {
    // J181 M3.
    let plugin = fixture().await;
    let rootless = remote(&plugin, "rootless", 1002).await;
    let rootful = remote(&plugin, "rootful", 0).await;
    assert_eq!(
        plugin.added_with(Some(rootless)).await,
        Some(json!({ "uid": 1002 }))
    );
    assert_eq!(plugin.added_with(Some(rootful)).await, None);
    assert_eq!(plugin.added_with(None).await, None);
}

/// Connect `host` as a mesh node with mesh SSH on, and return the actions the
/// worker called up to its first configuration.
async fn first_push(plugin: &MeshSshPlugin, host: uuid::Uuid, key: u8) -> Vec<(String, Value)> {
    let host = host.to_string();
    plugin
        .store
        .attach_named(
            &host,
            infraternal_plugin_mesh::policy::model::PublicKey([key; 32]),
            None,
            false,
            None,
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_ssh_hosts(host, enabled) VALUES (?, 1)")
        .bind(&host)
        .execute(&plugin.pool)
        .await
        .unwrap();
    let node = Arc::new(RestartableNode::new(host, host_key_fixture(key)));
    let task = tokio::spawn(plugin.node_connected(node.clone()).unwrap());
    node.wait_configurations(1).await;
    let calls = node.calls.lock().unwrap().clone();
    task.abort();
    calls
}

/// #1141: a rootful device (joined with `up --system`) gets no person
/// identity. With mesh SSH on, its push asks for no person key and turns the
/// client side off; no account is guessed. Control: a rootless device on the
/// same server gets a person key and its uid.
#[tokio::test]
async fn a_rootful_device_gets_no_person_identity() {
    let plugin = fixture_with_ca(Arc::new(crate::ca::tests::source(true))).await;
    mark_server_device(&plugin.pool).await;
    plugin
        .store
        .attach_named(
            SERVER_DEVICE,
            infraternal_plugin_mesh::policy::model::PublicKey([8; 32]),
            None,
            false,
            None,
        )
        .await
        .unwrap();
    let rootful = remote(&plugin, "rootful", 0).await;
    let rootless = remote(&plugin, "rootless", 1002).await;

    let calls = first_push(&plugin, rootful, 51).await;
    let actions: Vec<&str> = calls.iter().map(|(action, _)| action.as_str()).collect();
    assert!(
        !actions.contains(&"mesh-ssh-node.person_key"),
        "a rootful device was asked for a person key: {actions:?}"
    );
    let clients: Vec<&Value> = calls
        .iter()
        .filter(|(action, _)| action == "mesh-ssh-node.client")
        .map(|(_, input)| input)
        .collect();
    assert_eq!(clients, [&json!({ "person": null })]);

    let calls = first_push(&plugin, rootless, 52).await;
    let actions: Vec<&str> = calls.iter().map(|(action, _)| action.as_str()).collect();
    assert!(
        actions.contains(&"mesh-ssh-node.person_key"),
        "control: the rootless device got no person key: {actions:?}"
    );
    let client = calls
        .iter()
        .find(|(action, _)| action == "mesh-ssh-node.client")
        .map(|(_, input)| input)
        .expect("control: the rootless device got no client push");
    assert_eq!(client["person"], "kayg");
    assert_eq!(client["added_with"], json!({ "uid": 1002 }));
}

/// Every issued certificate is recorded for audit.
#[tokio::test]
async fn every_issued_certificate_is_recorded_for_audit() {
    // J181 M6.
    let plugin = fixture().await;
    let ca = CertificateAuthority::from_source(&crate::ca::tests::source(true)).unwrap();
    let subject = PublicKey::from_openssh(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGXPXKkPzpN6tM1N1a8nGiE0pBsTzZAOZn3ZK7mFx0z0",
    )
    .unwrap();
    let principals = ["db-01".to_owned()];
    let host = ca
        .issue_ssh_host(&HostRequest {
            subject: &subject,
            principals: &principals,
            now: now(),
            lifetime: 3600,
        })
        .unwrap();
    plugin.audit("host", &host).await.unwrap();
    let row: (String, String) = sqlx::query_as("SELECT kind, principals FROM mesh_ssh_issued")
        .fetch_one(&plugin.pool)
        .await
        .unwrap();
    assert_eq!(row, ("host".into(), r#"["db-01"]"#.into()));
}

/// Move one person's passkey tap outside the browser's admin window.
async fn close_window(plugin: &MeshSshPlugin, person: &str) {
    sqlx::query("UPDATE sessions SET fresh=unixepoch()-? WHERE user_id=?")
        .bind(AdminWindow::default().seconds() + 1)
        .bind(person)
        .execute(&plugin.pool)
        .await
        .unwrap();
}

/// The stale-tap answer is only for a person who may make the change: anyone else gets the one
/// refusal that never says which check failed. Reading the rules needs no new tap (#733).
#[tokio::test]
async fn only_an_administrator_is_asked_to_tap_again() {
    let plugin = fixture().await;
    close_window(&plugin, "kayg").await;
    close_window(&plugin, "bob").await;
    let input = br#"{"host":"server","enabled":true}"#;
    let changes = plugin.changes.subscribe();
    assert_eq!(
        plugin
            .call(
                "kayg",
                "kayg-token",
                &AdminWindow::default(),
                "mesh-ssh.set",
                input
            )
            .await,
        Err("confirm with your passkey again")
    );
    assert!(
        !changes.has_changed().unwrap(),
        "a refusal pushes nothing to nodes"
    );
    assert!(!plugin.enabled("server").await);
    assert_eq!(
        plugin
            .call(
                "bob",
                "bob-token",
                &AdminWindow::default(),
                "mesh-ssh.set",
                input
            )
            .await,
        Err(REFUSED)
    );
    plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.login-rules",
            b"{}",
        )
        .await
        .unwrap();
}

/// Each change records who changed what, in the same transaction as the change; a change that
/// does nothing, or fails, records nothing (#733).
#[tokio::test]
async fn every_setting_change_is_audited_with_its_content() {
    let plugin = fixture().await;
    let call = |action: &'static str, input: Value| {
        let plugin = plugin.clone();
        async move {
            plugin
                .call(
                    "kayg",
                    "kayg-token",
                    &AdminWindow::default(),
                    action,
                    &serde_json::to_vec(&input).unwrap(),
                )
                .await
        }
    };
    let rule = json!({"subject":"bob","account_kind":"named","account":"deploy","host":"server"});
    let id = call("mesh-ssh.login-rule-add", rule).await.unwrap()["id"].clone();
    for (action, input) in [
        (
            "mesh-ssh.names-match",
            json!({"host":"server","enabled":true}),
        ),
        ("mesh-ssh.set", json!({"host":"server","enabled":true})),
    ] {
        call(action, input).await.unwrap();
    }
    let reviewed = login_removal_input(&plugin, &id).await;
    call("mesh-ssh.login-rule-remove", reviewed.clone())
        .await
        .unwrap();
    // A used receipt cannot authorize another removal or generate a second audit.
    assert!(call("mesh-ssh.login-rule-remove", reviewed).await.is_err());
    assert!(
        call(
            "mesh-ssh.login-rule-add",
            json!({"subject":"bob","account_kind":"any","account":"root","host":null}),
        )
        .await
        .is_err()
    );
    let rows: Vec<(String, String, String, String)> =
        sqlx::query_as("SELECT user_id,action,resource,detail_json FROM mesh_audit ORDER BY id")
            .fetch_all(&plugin.pool)
            .await
            .unwrap();
    let rows: Vec<(&str, &str, &str, Value)> = rows
        .iter()
        .map(|(user, action, resource, detail)| {
            (
                user.as_str(),
                action.as_str(),
                resource.as_str(),
                serde_json::from_str(detail).unwrap(),
            )
        })
        .collect();
    let stored =
        json!({"id":id,"subject":"bob","account_kind":"named","account":"deploy","host":"server"});
    let resource = id.to_string();
    assert_eq!(
        rows,
        [
            (
                "kayg",
                "mesh-ssh.login-rule-add",
                resource.as_str(),
                stored.clone()
            ),
            (
                "kayg",
                "mesh-ssh.names-match",
                "server",
                json!({"host":"server","enabled":true})
            ),
            (
                "kayg",
                "mesh-ssh.set",
                "server",
                json!({"host":"server","enabled":true})
            ),
            (
                "kayg",
                "mesh-ssh.login-rule-remove",
                resource.as_str(),
                stored
            ),
        ]
    );
}

/// Removing a login rule wakes the engine that ends direct sessions, through the
/// plugin's real commit path: the session that ran as the removed account is
/// told to end, and the one running as an account still allowed is not.
#[tokio::test]
async fn removing_a_login_rule_ends_the_direct_sessions_it_allowed() {
    use crate::node_sign_in::{Authorization, NodeEnds, Sender, grant_reader};
    let plugin = fixture().await;
    let ends = NodeEnds::on(plugin.pool.clone());
    let plugin = plugin.with_ends(ends.clone());
    let added = plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.login-rule-add",
            br#"{"subject":"bob","account_kind":"named","account":"deploy","host":null}"#,
        )
        .await
        .unwrap();
    plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.login-rule-add",
            br#"{"subject":"bob","account_kind":"named","account":"stay","host":null}"#,
        )
        .await
        .unwrap();
    // An unknown machine has no logins at all, so the machine must exist.
    let host = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES (?,'bob','rootful',0,unixepoch())")
        .bind(host.as_bytes().as_slice())
        .execute(&plugin.pool)
        .await
        .unwrap();
    let (cut, kept) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let grant = login_access::grant(&plugin.pool, "bob", Some(host))
        .await
        .unwrap();
    for (session, account) in [(cut, "deploy"), (kept, "stay")] {
        let revision = ends.revision().await.unwrap();
        ends.issue(
            &Authorization {
                sign_in: crate::node_sign_in::sign_in_id("bob-token"),
                session,
                host,
                person: "bob",
                session_hash: "bob-token",
                account: Some(account),
                grant: &grant,
                opens: true,
                stream_until: 4_000_000_000,
            },
            revision,
            crate::node_sign_in::unix_now(),
            Some,
        )
        .await
        .unwrap();
    }
    let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
    let send: Sender = Arc::new(move |_, _, session, _| {
        let told = told.clone();
        Box::pin(async move {
            let _ = told.send(session);
            true
        })
    });
    let task = tokio::spawn(ends.clone().run(send, grant_reader(plugin.pool.clone())));
    let input = login_removal_input(&plugin, &added["id"]).await;
    plugin
        .call(
            "kayg",
            "kayg-token",
            &AdminWindow::default(),
            "mesh-ssh.login-rule-remove",
            serde_json::to_vec(&input).unwrap().as_slice(),
        )
        .await
        .unwrap();
    let first = tokio::time::timeout(std::time::Duration::from_secs(10), heard.recv())
        .await
        .expect("the removal reached the engine");
    assert_eq!(first, Some(Some(cut)));
    let extra = heard.try_recv();
    assert!(
        extra.is_err(),
        "the session still allowed is not cut: {extra:?} kept={kept}"
    );
    task.abort();
}
