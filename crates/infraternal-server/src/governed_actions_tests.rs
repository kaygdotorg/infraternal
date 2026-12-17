//! Governed actions through the real server: the release update actions and the publish node
//! assignment behave the same for the web canvas, scoped API keys (HTTP, the remote CLI and MCP)
//! and the local operator, behind one authority check with one audit entry per call (D318, D333,
//! D400, D410, #686).
//!
//! The fixture is the production router on a real SQLite file, with an owner, a Mesh member and
//! two publish-eligible nodes. Browsers are real WebSocket clients holding a session cookie, keys
//! are real bearer requests, and the local operator speaks over the private control socket. The
//! update actions run on the real updater against a loopback channel signed by throwaway keys;
//! only the applier records instead of switching. Nothing here stubs the authority check.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{ServerConfig, TlsFiles, open_database, router_with_agent};
use crate::embedded::EmbeddedAgent;
use crate::release_latest::test_services;
use crate::release_payload::tests::{Bucket, Release};
use axum::{Router, body::Body, extract::ConnectInfo, http::Request, http::StatusCode};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use infraternal_plugin_api::Operation;
use infraternal_plugin_release::{
    applier::{RollbackPlan, Started, UpdateApplier},
    latest::{DownloadError, ReleaseEngine, VerifiedLookup},
    service::{ReleaseService, settings_reader},
    update::{Confirmed, SERVER_IMAGE, Updater},
};
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use infraternal_test_support::SocketTempDir;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
use tower::ServiceExt;

/// The browser origin the fixture server accepts.
const ORIGIN: &str = "https://localhost:47362";
/// The publish node actions, spelled here so these tests state the public contract.
const PUBLISH_LIST: &str = "mesh.publish.assignment.list";
/// See [`PUBLISH_LIST`].
const PUBLISH_MARK: &str = "mesh.publish.assignment.mark";
/// See [`PUBLISH_LIST`].
const PUBLISH_UNMARK: &str = "mesh.publish.assignment.unmark";
/// A tagged node a scoped role may cover.
const COVERED: i64 = 101;
/// A tagged node outside the member's role.
const UNCOVERED: i64 = 102;

/// The release the fixture server runs.
const RUNNING: &str = "edge-20261114T000000Z";
/// An older release, staged by version.
const OLDER: &str = "edge-20261101T000000Z";
/// A newer release, which the channel announces.
const NEWER: &str = "edge-20261115T000000Z";

/// Where a test holds the updater's download until the test lets it go.
#[derive(Default)]
struct Hold {
    /// The address ending to stop at, once.
    armed: Mutex<Option<String>>,
    /// Signalled when a download stops there.
    reached: tokio::sync::Notify,
    /// Signalled to let it continue.
    go: tokio::sync::Notify,
}

/// The server's own downloader and verifier, with a place to hold one download.
struct HeldEngine {
    inner: Arc<dyn ReleaseEngine>,
    hold: Arc<Hold>,
}

impl ReleaseEngine for HeldEngine {
    fn download<'a>(
        &'a self,
        address: &'a str,
        destination: &'a Path,
        max: u64,
    ) -> Operation<'a, Result<(), DownloadError>> {
        Box::pin(async move {
            let held = {
                let mut armed = self.hold.armed.lock().unwrap();
                armed
                    .take_if(|ending| address.ends_with(ending.as_str()))
                    .is_some()
            };
            if held {
                self.hold.reached.notify_one();
                self.hold.go.notified().await;
            }
            self.inner.download(address, destination, max).await
        })
    }
    fn verify_version(
        &self,
        file: &std::fs::File,
        sums: &[u8],
        signature: &[u8],
    ) -> Result<(), &'static str> {
        self.inner.verify_version(file, sums, signature)
    }
    fn verify_image(
        &self,
        version: &std::fs::File,
        image: &std::fs::File,
        name: &str,
        sums: &[u8],
        signature: &[u8],
    ) -> Result<String, &'static str> {
        self.inner
            .verify_image(version, image, name, sums, signature)
    }
}

/// An applier that records which release it was handed instead of switching the process. Its
/// second field makes a roll back fail.
#[derive(Default)]
struct Recorder(
    Mutex<Vec<String>>,
    AtomicBool,
    Mutex<Option<RollbackPause>>,
    Mutex<Option<ForwardPause>>,
);

/// Hold an accepted forward worker before its final live check.
type ForwardPause = (
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<Result<(), &'static str>>,
);

/// Signals when preparation reaches the commit check, then waits for the test to resume.
type RollbackPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
    crate::update_apply::ServerApplier,
);

impl Recorder {
    /// Everything handed to the applier so far.
    fn seen(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl UpdateApplier for Recorder {
    fn apply(
        &self,
        release: Confirmed,
        admission: Arc<dyn infraternal_plugin_api::authority::Admission>,
        _audit: Option<infraternal_plugin_api::authority::RestartAudit>,
    ) -> Operation<'_, Result<Started, &'static str>> {
        let to = release.version().to_owned();
        self.0.lock().unwrap().push(to.clone());
        let pause = self.3.lock().unwrap().take();
        Box::pin(async move {
            if let Some((resume, done)) = pause {
                tokio::spawn(async move {
                    resume.await.unwrap();
                    let result = admission
                        .recheck(&infraternal_plugin_api::authority::ServerAdmin)
                        .await
                        .map_err(infraternal_plugin_api::authority::Refusal::message);
                    admission.finish(result).await;
                    done.send(result).unwrap();
                });
            } else {
                admission.finish(Ok(())).await;
            }
            Ok(Started {
                to,
                lost_since: None,
            })
        })
    }
    fn rollback(
        &self,
        admission: Arc<dyn infraternal_plugin_api::authority::Admission>,
        _review: infraternal_plugin_release::applier::RollbackReview,
    ) -> Operation<'_, Result<Started, &'static str>> {
        Box::pin(async move {
            if self.1.load(Ordering::Relaxed) {
                return Err(ROLLBACK_FAULT);
            }
            let pause = self.2.lock().unwrap().take();
            if let Some((ready, resume, applier)) = pause {
                ready.send(()).unwrap();
                resume.await.unwrap();
                let held = admission.clone();
                tokio::task::spawn_blocking(move || {
                    applier.prepare_rollback(
                        held.as_ref(),
                        OLDER,
                        &applier.rollback_plan().unwrap().copy_id,
                        || false,
                    )
                })
                .await
                .unwrap()?;
            } else {
                admission
                    .recheck(&infraternal_plugin_api::authority::ServerAdmin)
                    .await?;
            }
            self.0.lock().unwrap().push("rollback".into());
            Ok(Started {
                to: OLDER.into(),
                lost_since: Some(1_700_000_000),
            })
        })
    }
    fn rollback_plan(&self) -> Option<RollbackPlan> {
        Some(RollbackPlan {
            to: OLDER.into(),
            copy_taken_at: 1_700_000_000,
            copy_id: "fixture-copy".to_owned(),
        })
    }
}

/// The throwaway signed channel behind one server, and what its updater did.
struct Channel {
    /// Serves both releases while the server runs.
    _bucket: Bucket,
    /// What reached the applier.
    applied: Arc<Recorder>,
    /// Holds one download.
    hold: Arc<Hold>,
    /// Confirms the staged fixture the same way as the apply path.
    updater: Arc<Updater>,
    /// Keep the fixture keys and files alive.
    _releases: [Release; 2],
}

impl Channel {
    /// Sign [`OLDER`] and [`NEWER`], announce `NEWER` on edge, and give the server at `data` an
    /// updater running [`RUNNING`] that trusts only these keys.
    fn install(data: &Path, pool: &SqlitePool) -> Self {
        let older = Release::with_version(4096, OLDER);
        let newer = Release::with_version(4096, NEWER);
        let mut files = older.files.clone();
        files.extend(newer.files.clone());
        files.insert(
            "/releases/channels/edge.json".into(),
            format!("{{\"version\":\"{NEWER}\"}}").into_bytes(),
        );
        let bucket = Bucket::new(files);
        let hold = Arc::new(Hold::default());
        let engine: Arc<dyn ReleaseEngine> = Arc::new(HeldEngine {
            inner: test_services::engine(format!("{}{}", older.trust, newer.trust)),
            hold: hold.clone(),
        });
        let storage = crate::release_store::storage(pool.clone(), None);
        let updater = Arc::new(Updater::new(
            data,
            bucket.origin.clone(),
            RUNNING.into(),
            SERVER_IMAGE.into(),
            engine.clone(),
            settings_reader(storage.clone()),
        ));
        let lookup = VerifiedLookup::new(data.to_owned(), bucket.origin.clone(), engine)
            .with_updates(Ok(()))
            .with_updater(updater.clone());
        let applied = Arc::new(Recorder::default());
        let service = ReleaseService::new(pool.clone(), storage, Arc::new(lookup))
            .with_applier(applied.clone());
        test_services::install(data, service);
        Self {
            _bucket: bucket,
            applied,
            hold,
            updater,
            _releases: [older, newer],
        }
    }
}

/// A running server and direct access to its database for arranging cases.
struct Server {
    app: Router,
    address: SocketAddr,
    pool: SqlitePool,
    task: tokio::task::JoinHandle<()>,
    /// Serves the local operator on the private control socket.
    control: tokio::task::JoinHandle<()>,
    /// The signed update channel behind the release actions.
    channel: Channel,
    /// The server's private data folder, removed when the value drops.
    data: SocketTempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        self.control.abort();
    }
}

/// One random 43-character capability, the shape of both session cookies and API keys.
fn capability() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

/// The current Unix time.
fn now() -> i64 {
    super::unix_seconds().expect("current time")
}

/// Start the production router on a private data folder and serve it on a loopback port.
async fn server() -> Server {
    let data = SocketTempDir::new("restart/control.sock").expect("private test directory");
    let data_dir: PathBuf = data.to_path_buf();
    let (agent_socket, agent_peer) = tokio::net::UnixStream::pair().expect("socketpair");
    let config = ServerConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 47362)),
        data_dir: data_dir.clone(),
        public_origin: ORIGIN.to_owned(),
        passkey_domain: None,
        web_root: None,
        tls: Some(TlsFiles {
            certificate: PathBuf::from("unused.crt"),
            private_key: PathBuf::from("unused.key"),
        }),
        behind_proxy: false,
        trusted_proxies: Vec::new(),
        inherited: crate::InheritedListeners::default(),
    };
    let pool = open_database(&data_dir).await.expect("real SQLite");
    // The update channel is in place before the server builds its plugins; people are added
    // after, so the server still starts as a fresh one.
    let channel = Channel::install(&data_dir, &pool);
    let (app, _) = router_with_agent(config, EmbeddedAgent::from_test_socket(agent_socket))
        .await
        .expect("server router startup");
    seed(&pool).await;
    let control = serve_control(&data_dir);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    let served = app.clone();
    let task = tokio::spawn(async move {
        // The embedded agent's far end stays open as long as the server does.
        let _agent_peer = agent_peer;
        axum::serve(
            listener,
            served.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    Server {
        app,
        address,
        pool,
        task,
        control,
        channel,
        data,
    }
}

/// Serve the private control socket as the server's restart control does for operator actions:
/// admit only the local operator, read the header and answer.
fn serve_control(data: &Path) -> tokio::task::JoinHandle<()> {
    use std::os::unix::fs::DirBuilderExt;
    use tokio::io::AsyncReadExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(data.join("restart"))
        .expect("control folder");
    let listener =
        tokio::net::UnixListener::bind(data.join("restart/control.sock")).expect("control socket");
    let data = data.to_owned();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("control peer");
            let peer = stream.peer_cred().expect("peer").uid();
            if !crate::release_control::caller_allowed(peer, nix::unistd::geteuid().as_raw()) {
                continue;
            }
            let mut header = [0; 3];
            stream.read_exact(&mut header).await.expect("header");
            let data = data.clone();
            tokio::spawn(async move {
                let release = crate::release_control::registered(&data);
                let _ = crate::release_control::answer(&mut stream, release, &data).await;
            });
        }
    })
}

/// An owner, an administrator, a member, a second member, and two rootful Linux nodes under
/// different tags.
async fn seed(pool: &SqlitePool) {
    for (id, owner, admin) in [
        ("owner", 1, 0),
        ("admin", 0, 1),
        ("member", 0, 0),
        ("other", 0, 0),
    ] {
        sqlx::query("INSERT INTO users(id,name,owner,admin,recovery_hash,username,display_name) VALUES(?,?,?,?,'fixture',?,?)")
            .bind(id)
            .bind(id)
            .bind(owner)
            .bind(admin)
            .bind(id)
            .bind(id)
            .execute(pool)
            .await
            .expect("user");
    }
    sqlx::query("INSERT INTO plugin_settings(role,plugin,enabled,settings) VALUES('server','release',1,'{\"channel\":\"edge\"}')")
        .execute(pool)
        .await
        .expect("edge channel");
    for tag in ["web", "db"] {
        sqlx::query("INSERT INTO mesh_tags(name,created_at) VALUES(?,1)")
            .bind(tag)
            .execute(pool)
            .await
            .expect("tag");
    }
    for (node, tag) in [(COVERED, "web"), (UNCOVERED, "db")] {
        let host = uuid::Uuid::from_u128(u128::try_from(node).unwrap());
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootful',0,1)")
            .bind(host.as_bytes().as_slice())
            .execute(pool)
            .await
            .expect("host");
        sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address,linux_at_enrollment) VALUES(?,'root@fixture',1)")
            .bind(host.as_bytes().as_slice())
            .execute(pool)
            .await
            .expect("bootstrap evidence");
        sqlx::query("INSERT INTO mesh_nodes(id,name,public_key,dataplane_host) VALUES(?,?,?,?)")
            .bind(node)
            .bind(format!("node-{node}"))
            .bind(vec![u8::try_from(node).unwrap(); 32])
            .bind(host.to_string())
            .execute(pool)
            .await
            .expect("node");
        sqlx::query("INSERT INTO mesh_tag_members(tag_name,node_id) VALUES(?,?)")
            .bind(tag)
            .bind(node)
            .execute(pool)
            .await
            .expect("membership");
    }
}

impl Server {
    /// A live browser session for `user` whose passkey tap is `age` seconds old.
    async fn session(&self, user: &str, age: i64) -> String {
        let token = capability();
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES(?,?,'browser',?,?,1)")
            .bind(crate::auth::hash(&token))
            .bind(user)
            .bind(now() + 3600)
            .bind(now() - age)
            .execute(&self.pool)
            .await
            .expect("session");
        token
    }

    /// A live approved API key for `user` with exactly `scopes`.
    async fn key(&self, user: &str, scopes: &[&str]) -> String {
        let token = capability();
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'fixture-cli',?,?,?,0)")
            .bind(crate::auth::hash(&token))
            .bind(user)
            .bind(serde_json::to_string(scopes).unwrap())
            .bind(now())
            .bind(now() + 3600)
            .execute(&self.pool)
            .await
            .expect("key");
        token
    }

    /// Give `user` a Mesh role with `mesh.manage_nodes`, scoped to `tag` or global.
    async fn mesh_role(&self, user: &str, tag: Option<&str>) {
        let role = format!("{user}-nodes");
        sqlx::query("INSERT INTO mesh_roles(name,created_at) VALUES(?,1)")
            .bind(&role)
            .execute(&self.pool)
            .await
            .expect("role");
        sqlx::query("INSERT INTO mesh_role_actions(role_name,action,scope_tag) VALUES(?,'mesh.manage_nodes',?)")
            .bind(&role)
            .bind(tag)
            .execute(&self.pool)
            .await
            .expect("role action");
        sqlx::query("INSERT INTO mesh_user_roles(user_id,role_name) VALUES(?,?)")
            .bind(user)
            .bind(&role)
            .execute(&self.pool)
            .await
            .expect("assignment");
    }

    /// Call one action as the HTTP API does, optionally naming the client surface.
    async fn http(
        &self,
        key: &str,
        surface: Option<&str>,
        action: &str,
        input: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("/v1/actions/{action}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {key}"));
        if let Some(surface) = surface {
            request = request.header("infraternal-surface", surface);
        }
        let mut request = request
            .body(Body::from(input.to_string()))
            .expect("action request");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50_000))));
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("action response");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("action body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    /// Call one action as the web canvas does: a real socket, the Hello exchange, one Call.
    async fn web(&self, session: &str, action: &str, input: Value) -> (bool, Value) {
        let mut request = format!("ws://{}/v1/ws", self.address)
            .into_client_request()
            .expect("websocket request");
        request
            .headers_mut()
            .insert("origin", ORIGIN.parse().expect("origin"));
        request.headers_mut().insert(
            "cookie",
            format!("__Host-infraternal-session-0-1={session}")
                .parse()
                .expect("cookie"),
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(request)
            .await
            .expect("browser socket");
        let input = serde_json::to_vec(&input).expect("input");
        let mut wire = Vec::new();
        for frame in [
            Frame::Hello {
                version: 1,
                caps: 0,
                client_info: "governed-actions",
            },
            Frame::Call {
                call_id: 7,
                action_id: action,
                input_json: &input,
            },
        ] {
            encode_muxed_frame_into(0, &frame, &mut wire).expect("frame");
            socket
                .send(Message::Binary(wire.clone().into()))
                .await
                .expect("send");
        }
        let reply = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                let message = socket
                    .next()
                    .await
                    .expect("socket open")
                    .expect("socket frame");
                let Message::Binary(bytes) = message else {
                    continue;
                };
                let decoded = decode_muxed_frame(&bytes).expect("muxed frame");
                if let Frame::Result {
                    call_id: 7,
                    ok,
                    json,
                } = decoded.frame
                {
                    return (ok, serde_json::from_slice(json).expect("result JSON"));
                }
            }
        })
        .await
        .expect("a result arrived");
        let _ = socket.close(None).await;
        reply
    }

    /// Hold the update folder the way a running check or switch does, so that a call admitted
    /// meanwhile has to wait for it.
    fn hold_update_folder(&self) -> nix::fcntl::Flock<std::fs::File> {
        let folder = std::fs::File::open(self.data.join("updates")).expect("update folder");
        nix::fcntl::Flock::lock(folder, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_, error)| error)
            .expect("update folder lock")
    }

    /// What an update change could alter: the update state file and the saved release settings.
    async fn update_facts(&self) -> (Vec<u8>, String) {
        let state = std::fs::read(self.data.join("updates/state.json")).expect("update state");
        let settings = sqlx::query_scalar(
            "SELECT settings FROM plugin_settings WHERE role='server' AND plugin='release'",
        )
        .fetch_one(&self.pool)
        .await
        .expect("release settings");
        (state, settings)
    }

    /// Wait until a change of `action` has passed the check and is on record as under way.
    async fn admitted(&self, action: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                let open: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM action_audit WHERE action_id=? AND state='pending'",
                )
                .bind(action)
                .fetch_one(&self.pool)
                .await
                .expect("pending changes");
                if open > 0 {
                    return;
                }
                // sleep: the admission is a database write of the server's own; the timeout bounds this poll.
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the change was admitted");
    }

    /// Every recorded attempt of a governed action, oldest first:
    /// `(surface, actor, person, action, target, state)`.
    async fn audit(&self) -> Vec<(String, String, String, String, String, String)> {
        sqlx::query_as("SELECT surface,actor,COALESCE(person_id,''),action_id,COALESCE(target_id,''),state FROM action_audit ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .expect("action audit")
    }

    /// Whether the node holds the Publish role.
    async fn assigned(&self, node: i64) -> bool {
        sqlx::query_scalar("SELECT publish_assigned FROM mesh_nodes WHERE id=?")
            .bind(node)
            .fetch_one(&self.pool)
            .await
            .expect("node")
    }
}

/// D333/D410: an approved key with the read scope reads update state over HTTP, with no tap.
#[tokio::test]
async fn a_scoped_key_reads_update_status_over_http() {
    let server = server().await;
    let key = server.key("owner", &["settings:read"]).await;
    let (status, body) = server
        .http(&key, None, "release.update.status", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["current"], infraternal_plugin_api::VERSION);
    assert_eq!(
        server.audit().await,
        [(
            "api".into(),
            "key".into(),
            "owner".into(),
            "release.update.status".into(),
            String::new(),
            "complete".into()
        )]
    );
}

/// D410: an approved key with the write scope marks an eligible node, with no tap, and the call
/// leaves one audit entry naming the key's person, the surface, the node and the outcome.
#[tokio::test]
async fn a_scoped_key_marks_a_publish_node_over_http() {
    let server = server().await;
    let key = server.key("owner", &["mesh:write"]).await;
    let (status, body) = server
        .http(
            &key,
            Some("mcp"),
            PUBLISH_MARK,
            json!({"node": format!("node-{COVERED}")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["publish_node"]["node_id"], COVERED);
    assert!(server.assigned(COVERED).await);
    assert_eq!(
        server.audit().await,
        [(
            "mcp".into(),
            "key".into(),
            "owner".into(),
            PUBLISH_MARK.into(),
            COVERED.to_string(),
            "complete".into()
        )]
    );
}

/// D410: update writes are ordinary admin actions. A browser whose last tap is older than the
/// admin window is refused every one of them, a plain check included, and each refusal
/// is recorded.
#[tokio::test]
async fn a_browser_outside_the_admin_window_is_refused_every_update_write() {
    let server = server().await;
    let cutoff = infraternal_plugin_api::AdminWindow::default().seconds();
    let stale = server.session("owner", cutoff + 1).await;
    let rollback = infraternal_plugin_release::descriptor::UPDATE_ROLLBACK;
    assert_eq!(
        rollback.proof(),
        infraternal_plugin_api::authority::Proof::AdminWindow,
        "D432 keeps rollback under D410"
    );
    let writes = [
        ("release.update.check", json!({})),
        ("release.update.apply", json!({})),
        (rollback.id, json!({})),
        ("release.update.cancel", json!({})),
        ("release.update.settings", json!({"quiet_minutes": 9})),
        (PUBLISH_MARK, json!({"node": COVERED.to_string()})),
    ];
    for (action, input) in &writes {
        let (ok, body) = server.web(&stale, action, input.clone()).await;
        assert!(!ok, "{action} ran without the admin window: {body}");
        let expected = infraternal_plugin_api::authority::ChallengeEvent::new(
            action,
            infraternal_plugin_api::authority::Challenge::RENEW_ADMIN_WINDOW,
        );
        assert_eq!(body, serde_json::to_value(expected).unwrap(), "{action}");
    }
    assert!(!server.assigned(COVERED).await);
    let audit = server.audit().await;
    assert_eq!(audit.len(), writes.len(), "{audit:?}");
    for ((action, _), row) in writes.iter().zip(&audit) {
        assert_eq!(
            (row.0.as_str(), row.3.as_str(), row.5.as_str()),
            ("web", *action, "denied")
        );
    }
    // Reads stay open to a live session.
    let (ok, body) = server.web(&stale, "release.update.status", json!({})).await;
    assert!(ok, "{body}");
}

/// D29/D410: a Mesh member whose role holds `mesh.manage_nodes` for one tag marks the node under
/// that tag from the web and with a key, sees only covered nodes, and is refused every other node
/// and every release action.
#[tokio::test]
async fn a_mesh_role_covers_only_its_tagged_nodes() {
    let server = server().await;
    server.mesh_role("member", Some("web")).await;
    let browser = server.session("member", 0).await;
    let key = server
        .key("member", &["mesh:read", "mesh:write", "settings:write"])
        .await;
    let covered = json!({"node": COVERED.to_string()});
    let uncovered = json!({"node": UNCOVERED.to_string()});
    let (ok, body) = server.web(&browser, PUBLISH_MARK, covered.clone()).await;
    assert!(ok, "{body}");
    let (ok, _) = server.web(&browser, PUBLISH_MARK, uncovered.clone()).await;
    assert!(!ok);
    let (status, body) = server
        .http(&key, None, PUBLISH_MARK, uncovered.clone())
        .await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(!server.assigned(UNCOVERED).await);
    // The owner marks the other node; the member's list still names only the covered one.
    let owner = server.session("owner", 0).await;
    let (ok, body) = server.web(&owner, PUBLISH_MARK, uncovered).await;
    assert!(ok, "{body}");
    let (status, body) = server.http(&key, None, PUBLISH_LIST, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed: Vec<i64> = body["publish_nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .filter_map(|node| node["node_id"].as_i64())
        .collect();
    assert_eq!(listed, [COVERED]);
    let (status, _) = server
        .http(
            &key,
            None,
            "release.update.settings",
            json!({"quiet_minutes": 9}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// The web canvas receives the whole bounded history (30 entries), as the local command does.
#[tokio::test]
async fn a_full_update_history_reaches_the_browser() {
    let server = server().await;
    let updates = server.data.join("updates");
    std::fs::create_dir_all(&updates).expect("update folder");
    let entries: Vec<Value> = (0..30)
        .map(|at| {
            json!({"at": 1_764_000_000 + at, "kind": "rolled_back",
                "version": "edge-20261101T000000Z",
                "detail": "the new release did not pass its health check within two minutes, so the previous release was restored together with its database copy"})
        })
        .collect();
    std::fs::write(
        updates.join("history.json"),
        serde_json::to_vec(&entries).expect("history"),
    )
    .expect("history file");
    let session = server.session("owner", 0).await;
    let (ok, body) = server
        .web(&session, "release.update.history", json!({}))
        .await;
    assert!(ok, "{body}");
    assert_eq!(body["entries"].as_array().map(Vec::len), Some(30));
}

/// D371: the new scopes can be requested at sign-in, where a passkey tap approves them.
#[tokio::test]
async fn sign_in_offers_the_settings_and_mesh_scopes() {
    let server = server().await;
    let auth = crate::auth::Auth::new(server.pool.clone(), "localhost", ORIGIN)
        .await
        .expect("auth");
    for scope in ["settings:read", "settings:write", "mesh:read", "mesh:write"] {
        auth.device_start(
            "cli",
            vec![scope.to_owned()],
            std::net::IpAddr::from([127, 0, 0, 1]),
            now(),
        )
        .await
        .unwrap_or_else(|error| panic!("{scope}: {error}"));
    }
}

// ---- the same call on all five surfaces ------------------------------------------------------

/// The five surfaces, with the audit's word for each.
const SURFACES: [&str; 5] = ["local", "cli", "api", "web", "mcp"];

/// What a person holds for each surface: a session for the web and a key for the bearer ones.
/// The local operator needs neither.
struct Held {
    session: String,
    key: String,
}

impl Server {
    /// A fresh session and a key with every governed scope for `user`.
    async fn held(&self, user: &str) -> Held {
        Held {
            session: self.session(user, 0).await,
            key: self
                .key(
                    user,
                    &["settings:read", "settings:write", "mesh:read", "mesh:write"],
                )
                .await,
        }
    }

    /// Run one action on `surface`: the answer, or the refusal sentence.
    async fn run(
        &self,
        surface: &str,
        held: &Held,
        action: &str,
        input: Value,
    ) -> Result<Value, String> {
        use crate::release_control::{CallError, call};
        let refused = |body: Value| body["error"].as_str().unwrap_or("?").to_owned();
        match surface {
            "local" => call(&self.data, action, &input)
                .await
                .map_err(|error| match error {
                    CallError::Refused(reason) => reason,
                    other => format!("{other:?}"),
                }),
            "web" => {
                let (ok, body) = self.web(&held.session, action, input).await;
                if ok { Ok(body) } else { Err(refused(body)) }
            }
            client => {
                let header = (client != "api").then_some(client);
                let (status, body) = self.http(&held.key, header, action, input).await;
                if status == StatusCode::OK {
                    Ok(body)
                } else {
                    Err(refused(body))
                }
            }
        }
    }

    /// Everyone the audit names for calls from `surface`.
    async fn recorded_people(&self, surface: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT DISTINCT COALESCE(person_id,'') FROM action_audit WHERE surface=? ORDER BY 1",
        )
        .bind(surface)
        .fetch_all(&self.pool)
        .await
        .expect("recorded people")
    }

    /// The changes recorded for `surface`: `(action, target, state, result)`, oldest first.
    async fn changes(&self, surface: &str) -> Vec<(String, String, String, String)> {
        sqlx::query_as("SELECT action_id,COALESCE(target_id,''),state,result FROM action_audit WHERE surface=? AND minute IS NULL ORDER BY id")
            .bind(surface)
            .fetch_all(&self.pool)
            .await
            .expect("changes")
    }

    /// How many calls of `action` from `surface` the counted entries hold in `state`.
    async fn counted(&self, surface: &str, action: &str, state: &str) -> i64 {
        sqlx::query_scalar("SELECT COALESCE(SUM(calls),0) FROM action_audit WHERE surface=? AND action_id=? AND state=? AND minute IS NOT NULL")
            .bind(surface)
            .bind(action)
            .bind(state)
            .fetch_one(&self.pool)
            .await
            .expect("counted")
    }
}

/// The checks at the commit points (J1494 S6): a key that ends while an update change waits for
/// the update folder changes nothing. No check is made, no held release is dropped and no setting
/// is written.
#[tokio::test]
async fn a_key_that_ends_while_a_change_waits_for_the_update_folder_changes_nothing() {
    let server = Arc::new(server().await);
    let owner = server.held("owner").await;
    // A held release, so that a cancel has something to drop.
    server
        .run(
            "local",
            &owner,
            "release.update.check",
            json!({"version": OLDER}),
        )
        .await
        .unwrap();
    for (action, input) in [
        ("release.update.check", json!({})),
        ("release.update.cancel", json!({})),
        ("release.update.settings", json!({"automatic": false})),
        (
            "release.update.settings",
            json!({"automatic": false, "quiet_minutes": 9}),
        ),
    ] {
        // An old check time, so that any check that runs is visible in the state.
        let file = server.data.join("updates/state.json");
        let mut state: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        state["last_check"] = json!(1);
        std::fs::write(&file, serde_json::to_vec(&state).unwrap()).unwrap();
        let before = server.update_facts().await;
        let key = server.key("owner", &["settings:write"]).await;
        let folder = server.hold_update_folder();
        let call = tokio::spawn({
            let (server, key, input) = (server.clone(), key.clone(), input.clone());
            async move { server.http(&key, Some("cli"), action, input).await }
        });
        server.admitted(action).await;
        sqlx::query("UPDATE api_keys SET dead=1 WHERE token_hash=?")
            .bind(crate::auth::hash(&key))
            .execute(&server.pool)
            .await
            .unwrap();
        drop(folder);
        let (status, body) = call.await.unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN, "{action} {input} {body}");
        assert_eq!(server.update_facts().await, before, "{action} {input}");
    }
}

/// A failed state-file replacement leaves both settings at the values a restart reads.
#[tokio::test]
async fn a_failed_settings_change_keeps_both_values() {
    let server = server().await;
    let held = server.held("owner").await;
    let request = json!({"automatic": false, "quiet_minutes": 9});
    server
        .run("api", &held, "release.update.settings", request.clone())
        .await
        .unwrap();
    let before =
        infraternal_plugin_release::update::status(&server.data, infraternal_plugin_api::VERSION);
    assert_eq!((before.automatic, before.quiet_minutes), (false, Some(9)));

    let temporary = server.data.join("updates/state.json.tmp");
    std::fs::create_dir(&temporary).unwrap();
    let refused = server
        .run(
            "api",
            &held,
            "release.update.settings",
            json!({"automatic": true, "quiet_minutes": 12}),
        )
        .await;
    assert_eq!(refused.unwrap_err(), "the update state could not be saved");
    let reopened =
        infraternal_plugin_release::update::status(&server.data, infraternal_plugin_api::VERSION);
    assert_eq!(
        (reopened.automatic, reopened.quiet_minutes),
        (false, Some(9))
    );
}

/// A key's roll back is confirmed by the version it goes back to: without it, or with another one,
/// nothing is handed to the applier and the attempt is on record. The web app must also name
/// the reviewed database copy (J1494 S5, D333).
#[tokio::test]
async fn a_key_roll_back_names_the_version_it_restores() {
    let server = server().await;
    let held = server.held("owner").await;
    for surface in ["cli", "api", "mcp"] {
        for (input, refusal) in [
            (
                json!({}),
                "name the version to go back to as confirmation; the update status shows it",
            ),
            (
                json!({"version": NEWER}),
                "a roll back would restore a different version",
            ),
        ] {
            assert_eq!(
                server
                    .run(surface, &held, "release.update.rollback", input.clone())
                    .await
                    .unwrap_err(),
                refusal,
                "{surface} {input}"
            );
        }
        assert_eq!(
            server.changes(surface).await.len(),
            2,
            "{surface}: both refusals are on record"
        );
    }
    assert_eq!(
        server
            .run(
                "web",
                &held,
                "release.update.rollback",
                json!({"version": NEWER, "copy_id": "fixture-copy"})
            )
            .await
            .unwrap_err(),
        "a roll back would restore a different version"
    );
    for (input, expected) in [
        (
            json!({}),
            "review the version and database copy before rolling back",
        ),
        (
            json!({"version": OLDER, "copy_id": "old-copy"}),
            "the database copy changed; review the roll back again",
        ),
    ] {
        assert_eq!(
            server
                .run("web", &held, "release.update.rollback", input)
                .await
                .unwrap_err(),
            expected
        );
    }
    assert_eq!(server.channel.applied.seen(), Vec::<String>::new());
    for (surface, input) in [
        ("web", json!({"version": OLDER, "copy_id": "fixture-copy"})),
        ("mcp", json!({"version": OLDER})),
    ] {
        server
            .run(surface, &held, "release.update.rollback", input)
            .await
            .unwrap();
    }
    assert_eq!(server.channel.applied.seen(), ["rollback", "rollback"]);
}

/// A member whose role covers only some tags gets the same answer for a node that does not exist
/// and for one outside the role, over HTTP and in the web app, so names cannot be probed. The owner
/// is still told that there is no such node (J1494 N11).
#[tokio::test]
async fn a_tag_scoped_member_cannot_tell_an_unknown_node_from_an_uncovered_one() {
    let server = server().await;
    server.mesh_role("member", Some("web")).await;
    let member = server.held("member").await;
    for action in [PUBLISH_MARK, PUBLISH_UNMARK] {
        let mut http = Vec::new();
        let mut web = Vec::new();
        for node in ["node-102", "nowhere", "999"] {
            let input = json!({ "node": node });
            http.push(
                server
                    .http(&member.key, Some("cli"), action, input.clone())
                    .await,
            );
            web.push(server.web(&member.session, action, input).await);
        }
        assert_eq!(
            http[0],
            (StatusCode::FORBIDDEN, json!({"error": "not permitted"})),
            "{action}"
        );
        assert!(
            http.iter().all(|answer| *answer == http[0]),
            "{action} {http:?}"
        );
        assert!(
            web.iter().all(|answer| *answer == web[0]),
            "{action} {web:?}"
        );
    }
    let owner = server.held("owner").await;
    assert_eq!(
        server
            .run("api", &owner, PUBLISH_MARK, json!({"node": "nowhere"}))
            .await
            .unwrap_err(),
        "not found"
    );
}

/// When the action audit cannot be written, the local operator's publish change still happens
/// (D400) and is recorded for the owner; it is not refused as if the server had none (J1494 N9).
#[tokio::test]
async fn the_local_operator_publishes_when_the_audit_cannot_be_written() {
    let server = server().await;
    let held = server.held("owner").await;
    sqlx::query("CREATE TRIGGER refuse_audit BEFORE INSERT ON action_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        .execute(&server.pool)
        .await
        .unwrap();
    server
        .run("local", &held, PUBLISH_MARK, json!({"node": "node-101"}))
        .await
        .unwrap();
    assert!(server.assigned(COVERED).await);
    // A remote caller whose attempt cannot be recorded changes nothing.
    assert!(
        server
            .run("web", &held, PUBLISH_UNMARK, json!({"node": "node-101"}))
            .await
            .is_err()
    );
    assert!(server.assigned(COVERED).await);
}

/// Why the fixture's roll back fails when a test asks it to.
const ROLLBACK_FAULT: &str = "the roll back could not be prepared";

/// Every update change says what it acted on, also when it fails: the release a cancel dropped, the
/// release a check without a version found, the version a failed roll back would have restored and
/// the new settings (J1494 N8).
#[tokio::test]
async fn every_update_change_records_its_target() {
    let server = server().await;
    let held = server.held("owner").await;
    let go = |action: &'static str, input: Value| server.run("web", &held, action, input);
    go("release.update.check", json!({})).await.unwrap();
    go("release.update.check", json!({"version": OLDER}))
        .await
        .unwrap();
    go("release.update.cancel", json!({})).await.unwrap();
    server.channel.applied.1.store(true, Ordering::Relaxed);
    assert_eq!(
        go(
            "release.update.rollback",
            json!({"version": OLDER, "copy_id": "fixture-copy"})
        )
        .await
        .unwrap_err(),
        ROLLBACK_FAULT
    );
    go("release.update.settings", json!({"quiet_minutes": 9}))
        .await
        .unwrap();
    assert_eq!(
        server.changes("web").await,
        [
            row("release.update.check", NEWER, "complete", ""),
            row("release.update.check", OLDER, "complete", ""),
            row("release.update.cancel", OLDER, "complete", ""),
            row("release.update.rollback", OLDER, "failed", ROLLBACK_FAULT),
            row("release.update.settings", "quiet_minutes=9", "complete", ""),
        ]
    );
}

/// The parts of an update state that a caller acts on.
fn settled(state: &Value) -> Value {
    json!({
        "current": state["current"], "channel": state["channel"], "staged": state["staged"],
        "hold": state["hold"], "automatic": state["automatic"],
        "quiet_minutes": state["quiet_minutes"], "rollback": state["rollback"],
    })
}

/// The account a call by `person` is recorded for: the local operator's calls are the owner's
/// (D400), whoever the test holds credentials of.
fn recorded_for(surface: &str, person: &str) -> String {
    if surface == "local" { "owner" } else { person }.to_owned()
}

/// One audit row as [`Server::changes`] reads it.
fn row(action: &str, target: &str, state: &str, result: &str) -> (String, String, String, String) {
    (action.into(), target.into(), state.into(), result.into())
}

/// The seven update actions: the same authorised calls have the same effect from the local
/// command, a remote command, the HTTP API, the web canvas and MCP, and each call is on record
/// once with its surface, target and outcome.
#[tokio::test]
async fn the_update_actions_have_the_same_effect_on_all_five_surfaces() {
    update_parity("owner").await;
}

/// D410, #643: an administrator holds the same grant as the owner, with their own session and
/// key, so the whole parity holds for them too. The server machine's operator is nobody's role.
#[tokio::test]
async fn an_administrator_runs_every_update_action_on_all_five_surfaces() {
    update_parity("admin").await;
}

/// Fail when a declared governed action never reached this surface in the parity case.
fn assert_catalogue_covered(
    surface: &str,
    called: &std::collections::BTreeSet<&str>,
    definitions: &[infraternal_plugin_api::ActionDef],
) {
    assert_eq!(
        called,
        &definitions
            .iter()
            .map(|action| action.id)
            .collect::<std::collections::BTreeSet<_>>(),
        "{surface} action coverage"
    );
}

/// Run the update sequence on every surface with `person`'s credentials and compare the answers,
/// the effects and the audit.
async fn update_parity(person: &str) {
    let server = server().await;
    let mut seen = Vec::new();
    for surface in SURFACES {
        let held = server.held(person).await;
        let before = server.channel.applied.seen().len();
        let mut called = std::collections::BTreeSet::new();
        let mut go = |action: &'static str, input: Value| {
            called.insert(action);
            server.run(surface, &held, action, input)
        };
        let status = go("release.update.status", json!({})).await.unwrap();
        let checked = go("release.update.check", json!({"version": OLDER}))
            .await
            .unwrap();
        let set = go(
            "release.update.settings",
            json!({"automatic": false, "quiet_minutes": 7}),
        )
        .await
        .unwrap();
        let staged = go("release.update.status", json!({})).await.unwrap();
        let wrong = go("release.update.apply", json!({"version": NEWER}))
            .await
            .unwrap_err();
        let applied = go("release.update.apply", json!({"version": OLDER}))
            .await
            .unwrap();
        let back = go(
            "release.update.rollback",
            json!({"version": OLDER, "copy_id": "fixture-copy"}),
        )
        .await
        .unwrap();
        let cancelled = go("release.update.cancel", json!({})).await.unwrap();
        let history = go("release.update.history", json!({})).await.unwrap();
        let restored = go(
            "release.update.settings",
            json!({"automatic": true, "quiet_minutes": 5}),
        )
        .await
        .unwrap();
        assert_catalogue_covered(
            surface,
            &called,
            &infraternal_plugin_release::descriptor::UPDATE_ACTIONS,
        );
        seen.push(json!({
            "status": [status["current"], status["channel"]],
            "check": [checked["outcome"], checked["version"], settled(&checked["state"])],
            "set": settled(&set),
            "staged": settled(&staged),
            "wrong": wrong,
            "apply": applied,
            "rollback": back,
            "cancel": settled(&cancelled),
            "history": [history["entries"][0]["kind"], history["entries"][0]["version"]],
            "restored": settled(&restored),
        }));
        assert_eq!(
            server.channel.applied.seen()[before..],
            [OLDER.to_owned(), "rollback".to_owned()],
            "{surface}"
        );
        assert_eq!(
            server.changes(surface).await,
            [
                row("release.update.check", OLDER, "complete", ""),
                row(
                    "release.update.settings",
                    "automatic=false,quiet_minutes=7",
                    "complete",
                    ""
                ),
                row(
                    "release.update.apply",
                    NEWER,
                    "failed",
                    "a different release is staged"
                ),
                row("release.update.apply", OLDER, "complete", ""),
                row("release.update.rollback", OLDER, "complete", ""),
                row("release.update.cancel", OLDER, "complete", ""),
                row(
                    "release.update.settings",
                    "automatic=true,quiet_minutes=5",
                    "complete",
                    ""
                ),
            ],
            "{surface}"
        );
        for (action, calls) in [("release.update.status", 2), ("release.update.history", 1)] {
            assert_eq!(
                server.counted(surface, action, "complete").await,
                calls,
                "{surface} {action}"
            );
        }
        assert_eq!(
            server.recorded_people(surface).await,
            [recorded_for(surface, person)],
            "{surface}"
        );
    }
    assert_eq!(seen[0]["check"][0], "staged");
    assert_eq!(seen[0]["set"]["automatic"], false);
    assert_eq!(seen[0]["wrong"], "a different release is staged");
    for (surface, answers) in SURFACES.iter().zip(&seen) {
        assert_eq!(answers, &seen[0], "{surface} differs from {}", SURFACES[0]);
    }
}

/// Publish node mark, unmark and list: the same effect on all five surfaces, the same refusals for
/// an ineligible and an unknown node, one action entry per call and one mesh ledger entry per
/// change, each naming the surface. Retiring a node's host or removing the node ends its
/// assignment, and every surface then answers that there is no such node.
#[tokio::test]
async fn the_publish_assignment_has_the_same_effect_on_all_five_surfaces() {
    publish_parity("owner").await;
}

/// D410, #643: an administrator with no Mesh role marks, unmarks and lists publish nodes on
/// every surface, as the owner does.
#[tokio::test]
async fn an_administrator_assigns_publish_nodes_on_all_five_surfaces() {
    publish_parity("admin").await;
}

/// Run the publish assignment sequence on every surface with `person`'s credentials.
async fn publish_parity(person: &str) {
    let server = server().await;
    // A rootless host is not eligible.
    let rootless = uuid::Uuid::from_u128(900);
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1000,1)")
        .bind(rootless.as_bytes().as_slice())
        .execute(&server.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_nodes(id,name,public_key,dataplane_host) VALUES(103,'node-103',zeroblob(32),?)")
        .bind(rootless.to_string())
        .execute(&server.pool)
        .await
        .unwrap();
    for surface in SURFACES {
        let held = server.held(person).await;
        let mut called = std::collections::BTreeSet::new();
        let mut go = |action: &'static str, input: Value| {
            called.insert(action);
            server.run(surface, &held, action, input)
        };
        let covered = json!({"node": format!("node-{COVERED}")});
        let marked = go(PUBLISH_MARK, covered.clone()).await.unwrap();
        assert_eq!(
            (&marked["publish_node"]["node_id"], &marked["changed"]),
            (&json!(COVERED), &json!(true)),
            "{surface}"
        );
        assert!(server.assigned(COVERED).await);
        let listed = go(PUBLISH_LIST, json!({})).await.unwrap();
        assert_eq!(listed["publish_nodes"][0]["node_id"], COVERED, "{surface}");
        let again = go(PUBLISH_MARK, covered.clone()).await.unwrap();
        assert_eq!(again["changed"], false);
        let cleared = go(PUBLISH_UNMARK, covered.clone()).await.unwrap();
        assert_eq!(cleared["assigned"], false);
        assert!(!server.assigned(COVERED).await);
        let listed = go(PUBLISH_LIST, json!({})).await.unwrap();
        assert_eq!(listed["publish_nodes"], json!([]), "{surface}");
        for (node, refusal) in [
            ("node-103", "publish node ineligible"),
            ("nowhere", "not found"),
        ] {
            assert_eq!(
                go(PUBLISH_MARK, json!({"node": node})).await.unwrap_err(),
                refusal,
                "{surface} {node}"
            );
        }
        assert_catalogue_covered(
            surface,
            &called,
            &infraternal_plugin_mesh::descriptor::PUBLISH_ACTIONS,
        );
        let id = COVERED.to_string();
        assert_eq!(
            server.changes(surface).await,
            [
                row(PUBLISH_MARK, &id, "complete", ""),
                row(PUBLISH_MARK, &id, "complete", ""),
                row(PUBLISH_UNMARK, &id, "complete", ""),
                row(PUBLISH_MARK, "103", "failed", "publish node ineligible"),
                row(PUBLISH_MARK, "nowhere", "failed", "not found"),
            ],
            "{surface}"
        );
        assert_eq!(server.counted(surface, PUBLISH_LIST, "complete").await, 2);
        let ledger: Vec<(String, String)> = sqlx::query_as("SELECT action,user_id FROM mesh_audit WHERE json_extract(detail_json,'$.via')=? ORDER BY revision")
            .bind(surface)
            .fetch_all(&server.pool)
            .await
            .unwrap();
        let actor = recorded_for(surface, person);
        assert_eq!(
            ledger,
            [
                (PUBLISH_MARK.to_owned(), actor.clone()),
                (PUBLISH_UNMARK.to_owned(), actor.clone()),
            ],
            "{surface}"
        );
        assert_eq!(server.recorded_people(surface).await, [actor], "{surface}");
    }
    // Two assigned nodes leave: one by retiring its host, which removes the node in the same
    // transaction (#173), one by removing the node row.
    let held = server.held(person).await;
    for node in ["node-101", "node-102"] {
        server
            .run("web", &held, PUBLISH_MARK, json!({ "node": node }))
            .await
            .unwrap();
    }
    let before = server
        .run("web", &held, PUBLISH_LIST, json!({}))
        .await
        .unwrap();
    assert_eq!(before["publish_nodes"].as_array().map(Vec::len), Some(2));
    sqlx::query("UPDATE remote_hosts SET revoked_at=2 WHERE id=?")
        .bind(uuid::Uuid::from_u128(101).as_bytes().as_slice())
        .execute(&server.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM mesh_nodes WHERE id=102")
        .execute(&server.pool)
        .await
        .unwrap();
    for surface in SURFACES {
        let held = server.held(person).await;
        for node in ["node-101", "node-102"] {
            for action in [PUBLISH_MARK, PUBLISH_UNMARK] {
                assert_eq!(
                    server
                        .run(surface, &held, action, json!({ "node": node }))
                        .await
                        .unwrap_err(),
                    "not found",
                    "{surface} {action} {node}"
                );
            }
        }
        let listed = server
            .run(surface, &held, PUBLISH_LIST, json!({}))
            .await
            .unwrap();
        assert_eq!(listed["publish_nodes"], json!([]), "{surface}");
    }
}

/// Every remote surface refuses an ended key. The first known refusal is recorded; later uses are
/// unknown because an ended key no longer keeps its verifier.
#[tokio::test]
async fn a_missing_or_ended_authority_is_refused_and_recorded_on_every_remote_surface() {
    let server = server().await;
    let attempts = [
        ("release.update.status", json!({})),
        ("release.update.settings", json!({"automatic": false})),
        (PUBLISH_MARK, json!({"node": COVERED.to_string()})),
    ];
    let denied = || async {
        let calls: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(calls),0) FROM action_audit WHERE state='denied'",
        )
        .fetch_one(&server.pool)
        .await
        .unwrap();
        calls
    };
    // A member without a role, and a second person: neither holds a grant.
    for user in ["member", "other"] {
        let held = server.held(user).await;
        for surface in &SURFACES[1..] {
            for (action, input) in &attempts {
                let before = denied().await;
                let refusal = server
                    .run(surface, &held, action, input.clone())
                    .await
                    .unwrap_err();
                assert_eq!(refusal, "not permitted", "{user} {surface} {action}");
                assert_eq!(denied().await, before + 1, "{user} {surface} {action}");
            }
        }
    }
    // A revoked grant: the member's role covers the node until it is taken away.
    server.mesh_role("member", Some("web")).await;
    let member = server.held("member").await;
    for surface in &SURFACES[1..] {
        let covered = json!({"node": COVERED.to_string()});
        server
            .run(surface, &member, PUBLISH_MARK, covered.clone())
            .await
            .unwrap();
        server
            .run(surface, &member, PUBLISH_UNMARK, covered)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM mesh_user_roles")
        .execute(&server.pool)
        .await
        .unwrap();
    // Keys that cannot: no scope, expired, revoked.
    let read_only = server.key("owner", &["settings:read", "mesh:read"]).await;
    let expired = server.key("owner", &["settings:write", "mesh:write"]).await;
    let revoked = server.key("owner", &["settings:write", "mesh:write"]).await;
    let expired_id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE token_hash=?")
        .bind(crate::auth::hash(&expired))
        .fetch_one(&server.pool)
        .await
        .unwrap();
    let revoked_id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE token_hash=?")
        .bind(crate::auth::hash(&revoked))
        .fetch_one(&server.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE api_keys SET expires_at=? WHERE token_hash=?")
        .bind(now() - 1)
        .bind(crate::auth::hash(&expired))
        .execute(&server.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE api_keys SET dead=1 WHERE token_hash=?")
        .bind(crate::auth::hash(&revoked))
        .execute(&server.pool)
        .await
        .unwrap();
    for surface in ["cli", "api", "mcp"] {
        for (action, input) in &attempts[1..] {
            assert!(
                server
                    .run(surface, &member, action, input.clone())
                    .await
                    .is_err(),
                "a revoked grant: {surface} {action}"
            );
            for (label, key) in [
                ("scope-limited", &read_only),
                ("expired", &expired),
                ("revoked", &revoked),
            ] {
                let verifier = crate::auth::hash(key);
                let known: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE token_hash=?)")
                        .bind(&verifier)
                        .fetch_one(&server.pool)
                        .await
                        .unwrap();
                let before = denied().await;
                let header = (surface != "api").then_some(surface);
                let (status, body) = server.http(key, header, action, input.clone()).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{surface} {action} {body}");
                assert_eq!(
                    body,
                    json!({"error": "not permitted"}),
                    "{surface} {action}"
                );
                let after = denied().await;
                let expected = if known { before + 1 } else { before };
                assert_eq!(after, expected, "{surface} {action} {label}");
            }
        }
    }
    for id in [&expired_id, &revoked_id] {
        let retained: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_key_ended WHERE id=?)")
                .bind(id)
                .fetch_one(&server.pool)
                .await
                .unwrap();
        assert!(retained);
        let verifier_remains: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE id=?)")
                .bind(id)
                .fetch_one(&server.pool)
                .await
                .unwrap();
        assert!(!verifier_remains);
    }
    assert!(!server.assigned(COVERED).await);
    assert_eq!(server.channel.applied.seen(), Vec::<String>::new());
    let automatic = server
        .run("local", &member, "release.update.status", json!({}))
        .await
        .unwrap()["automatic"]
        .clone();
    assert_eq!(automatic, true);
}

/// D410, #643: a member and a removed account are refused every governed action on every remote
/// surface, each refusal is on record and nothing changes. The removed account here keeps its
/// role, session and key, so the grant itself refuses it, whatever else removal erases.
#[tokio::test]
async fn a_member_and_a_removed_administrator_are_refused_every_governed_action() {
    let server = server().await;
    let node = json!({"node": COVERED.to_string()});
    let attempts = [
        ("release.update.status", json!({})),
        ("release.update.check", json!({"version": OLDER})),
        ("release.update.apply", json!({})),
        ("release.update.rollback", json!({"version": OLDER})),
        ("release.update.cancel", json!({})),
        ("release.update.history", json!({})),
        ("release.update.settings", json!({"automatic": false})),
        (PUBLISH_LIST, json!({})),
        (PUBLISH_MARK, node.clone()),
        (PUBLISH_UNMARK, node),
    ];
    let member = server.held("member").await;
    let removed = server.held("admin").await;
    sqlx::query("UPDATE users SET removed_at=? WHERE id='admin'")
        .bind(now())
        .execute(&server.pool)
        .await
        .unwrap();
    for (person, held) in [("member", &member), ("admin", &removed)] {
        for surface in &SURFACES[1..] {
            for (action, input) in &attempts {
                assert_eq!(
                    server.run(surface, held, action, input.clone()).await,
                    Err("not permitted".to_owned()),
                    "{person} {surface} {action}"
                );
            }
            let (denied, other): (i64, i64) = sqlx::query_as("SELECT COALESCE(SUM(calls) FILTER (WHERE state='denied'),0),COALESCE(SUM(calls) FILTER (WHERE state<>'denied'),0) FROM action_audit WHERE surface=? AND person_id=?")
                .bind(surface)
                .bind(person)
                .fetch_one(&server.pool)
                .await
                .unwrap();
            assert_eq!(
                (denied, other),
                (i64::try_from(attempts.len()).unwrap(), 0),
                "{person} {surface}"
            );
        }
    }
    assert!(!server.assigned(COVERED).await);
    assert_eq!(server.channel.applied.seen(), Vec::<String>::new());
}

/// #643, #686 (J1557 probe 1): a removed holder of a Mesh role that was left behind, with a live
/// session and key, lists and marks nothing on any remote surface. Removal deletes all three in one
/// transaction, so this needs a hand-made database; the refusal is defence in depth.
#[tokio::test]
async fn a_removed_mesh_role_holder_is_refused_on_every_remote_surface() {
    let server = server().await;
    server.mesh_role("member", None).await;
    let held = server.held("member").await;
    for surface in &SURFACES[1..] {
        server
            .run(surface, &held, PUBLISH_LIST, json!({}))
            .await
            .unwrap();
    }
    sqlx::query("UPDATE users SET removed_at=? WHERE id='member'")
        .bind(now())
        .execute(&server.pool)
        .await
        .unwrap();
    for surface in &SURFACES[1..] {
        for (action, input) in [
            (PUBLISH_LIST, json!({})),
            (PUBLISH_MARK, json!({"node": COVERED.to_string()})),
        ] {
            assert_eq!(
                server.run(surface, &held, action, input).await,
                Err("not permitted".to_owned()),
                "{surface} {action}"
            );
        }
    }
    assert!(!server.assigned(COVERED).await);
}

/// A release that changed between the check one surface saw and the apply it asks for is refused,
/// whichever surface staged the other one.
#[tokio::test]
async fn a_changed_staged_release_is_not_applied() {
    let server = server().await;
    let held = server.held("owner").await;
    server
        .run(
            "cli",
            &held,
            "release.update.check",
            json!({"version": OLDER}),
        )
        .await
        .unwrap();
    server
        .run(
            "web",
            &held,
            "release.update.check",
            json!({"version": NEWER}),
        )
        .await
        .unwrap();
    for surface in SURFACES {
        let held = server.held("owner").await;
        assert_eq!(
            server
                .run(
                    surface,
                    &held,
                    "release.update.apply",
                    json!({"version": OLDER})
                )
                .await
                .unwrap_err(),
            "a different release is staged",
            "{surface}"
        );
    }
    assert_eq!(server.channel.applied.seen(), Vec::<String>::new());
}

/// A key revoked while its check downloads stages nothing, and a key revoked while apply
/// re-verifies switches nothing (D318: the check is asked again at the commit points).
#[tokio::test]
async fn authority_that_ends_during_slow_work_changes_nothing() {
    let server = Arc::new(server().await);
    let revoke = |key: String| {
        let pool = server.pool.clone();
        async move {
            sqlx::query("UPDATE api_keys SET dead=1 WHERE token_hash=?")
                .bind(crate::auth::hash(&key))
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let slow = |key: String, action: &'static str, input: Value| {
        let server = server.clone();
        tokio::spawn(async move { server.http(&key, Some("cli"), action, input).await })
    };
    let wait = || async {
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            server.channel.hold.reached.notified(),
        )
        .await
        .expect("the download started");
    };

    // The image download of an explicit check.
    let key = server.key("owner", &["settings:write"]).await;
    *server.channel.hold.armed.lock().unwrap() = Some(format!("{NEWER}/{SERVER_IMAGE}"));
    let check = slow(
        key.clone(),
        "release.update.check",
        json!({"version": NEWER}),
    );
    wait().await;
    revoke(key).await;
    server.channel.hold.go.notify_one();
    let (status, body) = check.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let owner = server.held("owner").await;
    let state = server
        .run("local", &owner, "release.update.status", json!({}))
        .await
        .unwrap();
    assert!(state["staged"].is_null(), "{state}");

    // Keep a real staged release and a saved hold. Both operations prepare state edits
    // after the channel read. Neither may publish those edits once the key has ended.
    server
        .run("local", &owner, "release.update.check", json!({}))
        .await
        .unwrap();
    let file = server.data.join("updates/state.json");
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    saved["last_check"] = json!(1);
    saved["hold"] = json!(OLDER);
    saved["available"] = Value::Null;
    let original = serde_json::to_vec(&saved).unwrap();
    std::fs::write(&file, &original).unwrap();
    let staged = server.data.join("updates/staged").join(SERVER_IMAGE);
    let image = std::fs::read(&staged).unwrap();
    for action in ["release.update.check", "release.update.apply"] {
        let key = server.key("owner", &["settings:write"]).await;
        *server.channel.hold.armed.lock().unwrap() = Some("channels/edge.json".to_owned());
        let work = slow(key.clone(), action, json!({}));
        wait().await;
        revoke(key).await;
        server.channel.hold.go.notify_one();
        let (status, body) = work.await.unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            original,
            "{action}: state and hold"
        );
        assert_eq!(std::fs::read(&staged).unwrap(), image, "{action}: stage");
        assert_eq!(server.channel.applied.seen(), Vec::<String>::new());
    }
    let outcomes: Vec<(String, String)> =
        sqlx::query_as("SELECT action_id,state FROM action_audit WHERE actor='key' ORDER BY id")
            .fetch_all(&server.pool)
            .await
            .unwrap();
    assert_eq!(
        outcomes,
        [
            ("release.update.check".to_owned(), "denied".to_owned()),
            ("release.update.check".to_owned(), "denied".to_owned()),
            ("release.update.apply".to_owned(), "denied".to_owned()),
        ]
    );
}

/// One wording for a refused action over HTTP, whatever the key and the action: an unknown key, an
/// ended key and a missing scope all read "not permitted", for governed actions and others, so a
/// refusal tells a caller nothing about the action (#686).
#[tokio::test]
async fn every_refused_http_action_reads_not_permitted() {
    let server = server().await;
    let unscoped = server.key("owner", &["settings:read"]).await;
    let revoked = server.key("owner", &["settings:write"]).await;
    sqlx::query("UPDATE api_keys SET dead=1 WHERE token_hash=?")
        .bind(crate::auth::hash(&revoked))
        .execute(&server.pool)
        .await
        .unwrap();
    for (key, action) in [
        ("not-a-stored-key", "release.update.status"),
        ("not-a-stored-key", PUBLISH_MARK),
        ("not-a-stored-key", "release.channel.set"),
        ("not-a-stored-key", "no.such.action"),
        (revoked.as_str(), "release.update.settings"),
        (revoked.as_str(), "no.such.action"),
        (unscoped.as_str(), PUBLISH_MARK),
    ] {
        let (status, body) = server.http(key, None, action, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{action} {body}");
        assert_eq!(body, json!({"error": "not permitted"}), "{action}");
    }
}

/// The Mac release check and its cancel (#685) pass the same check as every governed action: the
/// browser of the owner or an administrator needs no tap for them, a member and a removed account
/// are refused, and each call is on record.
#[tokio::test]
async fn the_mac_release_check_passes_the_one_authority_check() {
    let server = server().await;
    let macos = json!({"platform": "macos"});
    let cancel = json!({"request": "124c343d-e54e-43cb-be54-d02f84b7f294"});
    // The owner's tap is an hour old: a read does not need the admin window.
    let owner = server.session("owner", 3600).await;
    let admin = server.session("admin", 3600).await;
    let member = server.session("member", 0).await;
    let (_, answer) = server.web(&admin, "release.latest", macos.clone()).await;
    assert_ne!(answer["error"], "not permitted", "{answer}");
    let (ok, answer) = server
        .web(&admin, "release.latest.cancel", cancel.clone())
        .await;
    assert!(ok, "{answer}");
    let (_, answer) = server.web(&owner, "release.latest", macos.clone()).await;
    assert_ne!(answer["error"], "not permitted", "{answer}");
    let (ok, answer) = server
        .web(&owner, "release.latest.cancel", cancel.clone())
        .await;
    assert!(ok, "{answer}");
    for (action, input) in [
        ("release.latest", macos.clone()),
        ("release.latest.cancel", cancel.clone()),
    ] {
        let (ok, answer) = server.web(&member, action, input).await;
        assert!(!ok, "{action} {answer}");
        assert_eq!(answer["error"], "not permitted", "{action}");
    }
    let rows: Vec<(String, String, String, bool)> = sqlx::query_as(
        "SELECT surface,COALESCE(person_id,''),action_id,state='denied' FROM action_audit WHERE action_id LIKE 'release.latest%' ORDER BY action_id,person_id",
    )
    .fetch_all(&server.pool)
    .await
    .unwrap();
    let row = |person: &str, action: &str, denied: bool| {
        (
            "web".to_owned(),
            person.to_owned(),
            action.to_owned(),
            denied,
        )
    };
    assert_eq!(
        rows,
        [
            row("admin", "release.latest", false),
            row("member", "release.latest", true),
            row("owner", "release.latest", false),
            row("admin", "release.latest.cancel", false),
            row("member", "release.latest.cancel", true),
            row("owner", "release.latest.cancel", false),
        ]
    );
    sqlx::query("UPDATE users SET removed_at=? WHERE id='admin'")
        .bind(now())
        .execute(&server.pool)
        .await
        .unwrap();
    for (action, input) in [("release.latest", macos), ("release.latest.cancel", cancel)] {
        let (ok, answer) = server.web(&admin, action, input).await;
        assert!(!ok, "removed: {action} {answer}");
        assert_eq!(answer["error"], "not permitted", "removed: {action}");
    }
}

/// Put a verified fixture version and database backup in the private update folder.
fn rollback_fixture(data: &Path) -> PathBuf {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    let updates = data.join("updates");
    let previous = updates.join("previous");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&previous)
        .unwrap();
    for (name, content) in [
        (SERVER_IMAGE, b"previous image".to_vec()),
        (
            infraternal_plugin_release::apply::DATABASE,
            b"fixture copy".to_vec(),
        ),
        (
            infraternal_plugin_release::apply::FROM,
            json!({"version": OLDER, "path": "/fixture/infraternal"})
                .to_string()
                .into_bytes(),
        ),
    ] {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(previous.join(name))
            .unwrap()
            .write_all(&content)
            .unwrap();
    }
    updates
}

/// A key revoked during rollback preparation cannot commit the rollback.
#[tokio::test]
async fn a_revoked_key_cannot_commit_a_prepared_rollback() {
    an_expired_release_caller_cannot_commit_rollback("api", "not permitted").await;
}

/// A browser window that closes during preparation cannot switch the release.
#[tokio::test]
async fn a_closed_browser_window_cannot_commit_a_prepared_rollback() {
    an_expired_release_caller_cannot_commit_rollback("web", infraternal_plugin_api::CONFIRM_AGAIN)
        .await;
}

/// Pause the real rollback just before its guard and retire the original caller there.
async fn an_expired_release_caller_cannot_commit_rollback(surface: &str, reason: &str) {
    let server = server().await;
    let held = server.held("owner").await;
    let updates = rollback_fixture(&server.data);
    let applier =
        crate::update_apply::ServerApplier::new(&server.data, SERVER_IMAGE, server.pool.clone());
    assert_eq!(applier.rollback_plan().unwrap().to, OLDER);
    let (ready, prepared) = tokio::sync::oneshot::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    *server.channel.applied.2.lock().unwrap() = Some((ready, paused, applier));

    let action = server.run(
        surface,
        &held,
        "release.update.rollback",
        json!({"version": OLDER, "copy_id": "fixture-copy"}),
    );
    let revoke = async {
        prepared.await.unwrap();
        if surface == "web" {
            sqlx::query("UPDATE sessions SET fresh=unixepoch()-3601")
                .execute(&server.pool)
                .await
                .unwrap();
        } else {
            sqlx::query("UPDATE api_keys SET dead=1")
                .execute(&server.pool)
                .await
                .unwrap();
        }
        resume.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(action, revoke);

    assert_eq!(result, Err(reason.to_owned()));
    assert_eq!(server.channel.applied.seen(), Vec::<String>::new());
    assert!(!updates.join("current").exists());
    assert!(
        !updates
            .join(infraternal_plugin_release::apply::PENDING)
            .exists()
    );
    // A refusal replaces the pending change with a counted audit denial.
    let denial: (String, String, String, i64) = sqlx::query_as(
        "SELECT COALESCE(target_id,''),state,result,calls FROM action_audit
         WHERE surface=? AND action_id='release.update.rollback' AND minute IS NOT NULL",
    )
    .bind(surface)
    .fetch_one(&server.pool)
    .await
    .unwrap();
    let code = if surface == "web" {
        infraternal_plugin_api::authority::Challenge::RENEW_ADMIN_WINDOW.code()
    } else {
        "not_permitted"
    };
    assert_eq!(
        denial,
        (OLDER.to_owned(), "denied".to_owned(), code.to_owned(), 1)
    );
}

/// The accepted browser action stays pending until its worker reports the late denial.
#[tokio::test]
async fn accepted_update_now_audit_waits_for_its_worker() {
    let server = server().await;
    let owner = server.held("owner").await;
    server
        .run(
            "api",
            &owner,
            "release.update.check",
            json!({"version":NEWER}),
        )
        .await
        .unwrap();
    let (go, resume) = tokio::sync::oneshot::channel();
    let (done, result) = tokio::sync::oneshot::channel();
    *server.channel.applied.3.lock().unwrap() = Some((resume, done));
    let action = "release.update.apply";
    let accepted = server
        .run("web", &owner, action, json!({"version":NEWER}))
        .await
        .unwrap();
    assert_eq!(accepted["to"], NEWER);
    let before = server.changes("web").await;
    sqlx::query("UPDATE sessions SET fresh=unixepoch()-3601 WHERE token_hash=?")
        .bind(crate::auth::hash(&owner.session))
        .execute(&server.pool)
        .await
        .unwrap();
    go.send(()).unwrap();
    assert_eq!(
        result.await.unwrap(),
        Err(infraternal_plugin_api::CONFIRM_AGAIN)
    );
    assert_eq!(before, [row(action, NEWER, "pending", "")]);
    assert_eq!(
        server.changes("web").await,
        [] as [(String, String, String, String); 0]
    );
    assert_eq!(server.counted("web", action, "denied").await, 1);
}

/// An unnamed apply persists the verified release even when admission saw an older stage.
#[tokio::test]
async fn unnamed_update_persists_the_verified_target_before_reply() {
    let server = Arc::new(server().await);
    let owner = server.held("owner").await;
    server
        .run(
            "api",
            &owner,
            "release.update.check",
            json!({"version": NEWER}),
        )
        .await
        .unwrap();
    let path = server.data.join("updates/state.json");
    let updated = std::fs::read(&path).unwrap();
    let mut earlier: Value = serde_json::from_slice(&updated).unwrap();
    earlier["staged"] = json!(OLDER);
    let lock = server.hold_update_folder();
    std::fs::write(&path, serde_json::to_vec(&earlier).unwrap()).unwrap();
    let action = "release.update.apply";
    let (resume, paused) = tokio::sync::oneshot::channel();
    let (done, result) = tokio::sync::oneshot::channel();
    *server.channel.applied.3.lock().unwrap() = Some((paused, done));
    let call = tokio::spawn({
        let server = server.clone();
        async move { server.run("web", &owner, action, json!({})).await }
    });
    server.admitted(action).await;
    assert_eq!(
        server.changes("web").await,
        [row(action, OLDER, "pending", "")]
    );
    std::fs::write(path, updated).unwrap();
    drop(lock);
    let accepted = call.await.unwrap().unwrap();
    assert_eq!(accepted["to"], NEWER);
    let pending = server.changes("web").await;
    resume.send(()).unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    assert_eq!(pending, [row(action, NEWER, "pending", "")]);
}

/// A manual forward switch refused at publication keeps the operator's stage and rollback copy.
#[tokio::test]
async fn shortening_the_window_refuses_an_update_now_switch() {
    use crate::action_authority::{Caller, Gate};
    use infraternal_plugin_api::authority::{ActionCall, Challenge, ServerAdmin, Surface};
    use infraternal_plugin_release::{
        apply::{self, Pending, Phase},
        descriptor::UPDATE_APPLY,
    };

    let server = server().await;
    let owner = server.held("owner").await;
    server
        .run(
            "web",
            &owner,
            "release.update.settings",
            json!({"automatic":false}),
        )
        .await
        .unwrap();
    server
        .run(
            "api",
            &owner,
            "release.update.check",
            json!({"version":NEWER}),
        )
        .await
        .unwrap();
    let account = server.session("owner", 600).await;
    let window = infraternal_plugin_api::AdminWindow::default();
    let gate = Gate {
        pool: server.pool.clone(),
        admin_window: window.clone(),
        surface: Surface::Web,
        caller: Caller::Session {
            person: "owner".into(),
            token_hash: crate::auth::hash(&account),
        },
        refusal: Arc::default(),
    };
    let admission = gate
        .admit(&ActionCall {
            action: UPDATE_APPLY,
            target: Some(NEWER.to_owned()),
            grant: &ServerAdmin,
        })
        .await
        .unwrap();
    let updates = rollback_fixture(&server.data);
    let backup = updates.join("previous").join(apply::DATABASE);
    let candidate = server.channel.updater.confirm_staged().await.unwrap();
    let switch = apply::install(candidate, SERVER_IMAGE).unwrap();
    let running = std::fs::File::open(updates.join("previous").join(SERVER_IMAGE)).unwrap();
    let previous = switch
        .prepare_previous(&running, SERVER_IMAGE, None)
        .unwrap();
    crate::update_apply::copy_database(&server.pool, &previous.database_copy())
        .await
        .unwrap();
    let pending = Pending {
        phase: Phase::Switching,
        from_version: RUNNING.into(),
        from_sha256: previous.sha256.clone(),
        from_path: "/fixture/infraternal".into(),
        to_version: NEWER.into(),
        to_sha256: switch.digest().unwrap(),
        ca_warm: false,
        started: now(),
        reason: None,
        undo_attempts: 0,
        forward_audit: None,
        sessions: vec![],
    };
    let (send, mut restart) = tokio::sync::mpsc::channel(1);
    let writer = server.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let attempt = async {
        entered.send(()).unwrap();
        crate::update_apply::publish_switch(
            &server.pool,
            switch,
            previous,
            &pending,
            Some(admission.as_ref()),
            &send,
        )
        .await
    };
    let shorten = async {
        ready.await.unwrap();
        window.publish_minutes(5);
        writer.rollback().await.unwrap();
    };
    let (result, ()) = tokio::join!(attempt, shorten);
    assert_eq!(result, Err(Challenge::RENEW_ADMIN_WINDOW.message()));
    assert!(restart.try_recv().is_err());
    assert_eq!(std::fs::read(backup).unwrap(), b"fixture copy");
    assert!(updates.join("staged").join(SERVER_IMAGE).is_file());
    assert!(!updates.join(apply::PENDING).exists());
    assert!(!updates.join("current").exists());
}

/// Release settings recheck browser freshness after waiting for the automatic switch lock.
#[tokio::test]
async fn a_closed_browser_window_leaves_release_settings_unchanged() {
    let server = server().await;
    let owner = server.held("owner").await;
    server
        .run(
            "web",
            &owner,
            "release.update.settings",
            json!({"automatic":true}),
        )
        .await
        .unwrap();
    let before = server.update_facts().await;
    let folder = server.hold_update_folder();
    let action = "release.update.settings";
    let call = server.run(
        "web",
        &owner,
        action,
        json!({"automatic":false, "quiet_minutes":9}),
    );
    let close = async {
        server.admitted(action).await;
        sqlx::query("UPDATE sessions SET fresh=unixepoch()-3601")
            .execute(&server.pool)
            .await
            .unwrap();
        drop(folder);
    };
    let (result, ()) = tokio::join!(call, close);
    assert_eq!(
        result,
        Err(infraternal_plugin_api::CONFIRM_AGAIN.to_owned())
    );
    assert_eq!(server.update_facts().await, before);
}

/// An expired rollback caller leaves no pending switch or changed boot pointer.
#[tokio::test]
async fn rollback_caller_timeout_does_not_abandon_a_switch() {
    use crate::action_authority::{Caller, Gate};
    use infraternal_plugin_api::authority::{ActionCall, ServerAdmin, Surface};
    use infraternal_plugin_release::{applier::RollbackReview, descriptor::UPDATE_ROLLBACK};

    let server = server().await;
    let updates = rollback_fixture(&server.data);
    let pointer = Path::new("releases").join(infraternal_plugin_api::VERSION);
    std::os::unix::fs::symlink(&pointer, updates.join("current")).unwrap();
    let gate = Gate {
        pool: server.pool.clone(),
        admin_window: infraternal_plugin_api::AdminWindow::default(),
        surface: Surface::Local,
        caller: Caller::Local {
            uid: nix::unistd::geteuid().as_raw(),
        },
        refusal: Arc::default(),
    };
    let admitted = gate
        .admit(&ActionCall {
            action: UPDATE_ROLLBACK,
            target: Some(OLDER.to_owned()),
            grant: &ServerAdmin,
        })
        .await
        .unwrap();
    let applier =
        crate::update_apply::ServerApplier::new(&server.data, SERVER_IMAGE, server.pool.clone());
    let held = server.hold_update_folder();
    let plan = applier.rollback_plan().unwrap();
    let wait = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        applier.rollback(
            admitted,
            RollbackReview {
                version: Some(plan.to),
                copy_id: Some(plan.copy_id),
            },
        ),
    )
    .await;
    assert!(wait.is_err());
    drop(held);
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let changes = server.changes("local").await;
            if changes.iter().any(|(_, _, state, _)| state != "pending") {
                assert_eq!(
                    changes,
                    [row(
                        UPDATE_ROLLBACK.id,
                        OLDER,
                        "failed",
                        "the roll back request ended"
                    )]
                );
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_link(updates.join("current")).unwrap(),
        pointer
    );
    assert!(
        !updates
            .join(infraternal_plugin_release::apply::PENDING)
            .exists()
    );
}
