//! An iPhone's slice-1 path end to end, on Linux, against the real server
//! (#580, L3): a software P-256 key stands in for the Secure Enclave and uses
//! only `infraternal-link` (no OpenSSL on the device side).
//!
//! The device is approved through the real device-code routes, joins over
//! real HTTPS (rustls, the invitation's pinned root) at `/remote/join`, and
//! holds its QUIC link to the real leg-B listeners. The tests then prove
//! what a device link may never do, and what ends it: a server leaf
//! rotation it survives, a copied old leaf and a wrong CA it refuses, its
//! removal, a revoked or expired certificate, and a newer link.
//!
//! Every socket is on 127.0.0.1; nothing leaves the host.
use super::*;
use crate::{
    remote_device_link::NotAdmitted,
    remote_runtime::{RemoteHosts, RemoteListeners},
};
use infraternal_agent::{remote_native::NativeChannel, remote_tls::Identity, transport::Transmit};
use infraternal_link::{
    device::{
        DeviceLink,
        close::{EXPIRED, REFUSED, REPLACED, REVOKED, UNAVAILABLE},
    },
    identity::{IdentitySigner, SoftwareP256},
    join::{JoinError, Joined},
    server_leaf_floor::ServerLeafFloor,
};
use infraternal_protocol::Frame;
use quinn::rustls::pki_types::CertificateDer;
use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

/// The `client_info` the test device sends in its Hello.
const DEVICE: &str = "infraternal-test-device/1";

/// Counts the test devices, so each one asks from its own source address.
static SOURCES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

/// `request`, as the runtime's source admission would deliver it from
/// `source`: device-code starts are limited per source, and a test that
/// approves many devices must not share one. The address is only a label
/// inside this process; nothing is sent to it.
async fn request_from(
    app: &Router,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    origin: &str,
    source: std::net::IpAddr,
) -> Response {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("origin", origin)
        .extension(crate::runtime::ClientAddress(source));
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", format!("__Host-infraternal-session-0-1={cookie}"));
    }
    app.clone()
        .oneshot(
            builder
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap()
}

/// One running server: the app routes over real HTTPS, the leg-B listeners,
/// and what the tests need to reach into.
struct DeviceServer {
    app: Router,
    /// Bind explicit plugin fixtures to the same runtime as the HTTPS route.
    #[cfg(feature = "mesh")]
    hosts: RemoteHosts,
    auth: Auth,
    pool: SqlitePool,
    store: EnrollmentStore,
    session: String,
    material: crate::ca::CaMaterial,
    leaf: Identity,
    listeners: RemoteListeners,
    https: SocketAddr,
    https_task: tokio::task::JoinHandle<()>,
}

impl Drop for DeviceServer {
    fn drop(&mut self) {
        self.https_task.abort();
    }
}

/// Unix seconds now.
fn unix_now() -> i64 {
    super::now().unwrap()
}

/// Start a server whose CA is unlocked, whose leg-B listeners serve a fresh
/// leaf for `localhost`, and whose `/remote/join` is served over HTTPS with
/// that same CA-issued leaf.
async fn device_server() -> DeviceServer {
    let (store, pool, _) = crate::enrollment::authority::tests::enrolled().await;
    let auth = Auth::new(
        pool.clone(),
        "auth.example.test",
        "https://auth.example.test",
    )
    .await
    .unwrap();
    let session = session(&pool).await;
    let material = crate::ca::tests::test_material();
    let leaf = crate::server_leaf::issue(&material, "localhost", None, unix_now() - 3600).unwrap();
    let hosts = RemoteHosts::default();
    let listeners = RemoteListeners::start(
        "127.0.0.1:0".parse().unwrap(),
        &leaf,
        std::slice::from_ref(material.issuer()),
        store.clone(),
        hosts.clone(),
    )
    .await
    .unwrap();
    let source = Arc::new(crate::ca_memory::MemoryCaSource::cold_start_with_https(
        material.issuer().clone(),
        material.issuer().clone(),
    ));
    let endpoint = EnrollmentEndpoint {
        ca_der: material.issuer().to_der().unwrap(),
        endpoint: Some(listeners.local_addr().unwrap()),
        server_name: "localhost".into(),
    };
    let issuer = InvitationIssuer::new(
        auth.clone(),
        pool.clone(),
        store.clone(),
        EnrollmentService {
            source: source.clone(),
            endpoint: endpoint.clone(),
        },
    );
    let app = crate::auth::router_with_invitation_issuer(auth.clone(), Some(issuer))
        .merge(router_with_store(
            auth.clone(),
            pool.clone(),
            store.clone(),
            source.clone(),
            endpoint,
        ))
        .merge(crate::remote_agent_http::router(
            hosts.clone(),
            store.clone(),
        ));
    source
        .unlock_from(&Administrator(material.clone()))
        .unwrap();
    let config = axum_server::tls_openssl::OpenSSLConfig::from_der(
        &leaf.certificate.to_der().unwrap(),
        &leaf.key.private_key_to_der().unwrap(),
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let https = listener.local_addr().unwrap();
    let served = app.clone();
    let https_task = tokio::spawn(async move {
        let _ = axum_server::from_tcp(listener)
            .unwrap()
            .acceptor(crate::server_tls::acceptor(config))
            .serve(served.into_make_service())
            .await;
    });
    DeviceServer {
        app,
        #[cfg(feature = "mesh")]
        hosts,
        auth,
        pool,
        store,
        session,
        material,
        leaf,
        listeners,
        https,
        https_task,
    }
}

impl DeviceServer {
    /// Approve `signer`'s key as a new device through the device-code routes
    /// (start, owner inspect and approve, redeem) and return its invitation,
    /// pointed at this server's real HTTPS listener.
    async fn invitation(&self, signer: &dyn IdentitySigner) -> JoinInvitation {
        let now = unix_now();
        self.auth.set_test_http_time(now);
        let digest = infraternal_link::csr::key_digest(signer).unwrap();
        let fingerprint = format!("SHA256:{}", FINGERPRINT_B64.encode(digest));
        let [_, _, high, low] = SOURCES
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_be_bytes();
        let source = std::net::IpAddr::from([127, high, low, 1]);
        let start = request_from(
            &self.app,
            "/auth/device-start",
            json!({"kind": "join_machine", "device": "iphone", "request": {
                "host_id": Uuid::new_v4(), "hostname": "test-iphone", "mode": "device",
                "key_fingerprint": fingerprint}}),
            None,
            "https://auth.example.test",
            source,
        )
        .await;
        assert_eq!(start.status(), StatusCode::OK);
        let approval: Value =
            serde_json::from_slice(&start.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let inspected = request(
            &self.app,
            "/auth/device-inspect",
            json!({"code": approval["user_code"]}),
            Some(&self.session),
            "https://auth.example.test",
        )
        .await;
        assert_eq!(inspected.status(), StatusCode::OK);
        self.auth
            .approve_without_passkey_for_tests(
                &self.session,
                approval["user_code"].as_str().unwrap(),
                now,
            )
            .await
            .unwrap();
        let redeemed = request_from(
            &self.app,
            "/auth/device-redeem",
            json!({"token": approval["poll_token"]}),
            None,
            "",
            source,
        )
        .await;
        assert_eq!(redeemed.status(), StatusCode::OK);
        let mut invitation: JoinInvitation =
            serde_json::from_slice(&redeemed.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        // The approval page's origin is a test name; the join goes to the
        // real HTTPS listener, as a device would reach the public origin.
        invitation.public_origin = format!("https://localhost:{}", self.https.port());
        invitation
    }

    /// Approve and join a fresh software P-256 device; returns its join
    /// result and how long the HTTPS join took.
    async fn joined_device(&self) -> (Joined, Duration) {
        let signer = Arc::new(SoftwareP256::generate().unwrap());
        let invitation = self.invitation(signer.as_ref()).await;
        let started = Instant::now();
        let joined = infraternal_link::join::join(invitation, signer)
            .await
            .unwrap();
        (joined, started.elapsed())
    }

    /// Verify the public HTTPS hop, then open its dedicated device WebSocket.
    async fn device_carrier(
        &self,
    ) -> infraternal_agent::remote_websocket::WebSocketCarrier<
        tokio_openssl::SslStream<tokio::net::TcpStream>,
    > {
        use infraternal_agent::remote_websocket::{WebSocketCarrier, carrier_config};
        use openssl::ssl::{SslConnector, SslMethod};
        let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
        connector
            .cert_store_mut()
            .add_cert(self.material.issuer().clone())
            .unwrap();
        let tls = connector
            .build()
            .configure()
            .unwrap()
            .into_ssl("localhost")
            .unwrap();
        let tcp = tokio::net::TcpStream::connect(self.https).await.unwrap();
        let mut stream = tokio_openssl::SslStream::new(tls, tcp).unwrap();
        std::pin::Pin::new(&mut stream).connect().await.unwrap();
        let route = format!("wss://localhost:{}/remote/device", self.https.port());
        let (socket, _) =
            tokio_tungstenite::client_async_with_config(route, stream, Some(carrier_config()))
                .await
                .unwrap();
        WebSocketCarrier::new(socket)
    }

    /// Revoke the device using the production retirement fence and time its commit.
    async fn retire_device(&self, device: Uuid) -> Instant {
        let mut transaction = self.pool.begin().await.unwrap();
        sqlx::query("UPDATE remote_hosts SET revoked_at=? WHERE id=?")
            .bind(unix_now())
            .bind(device.as_bytes().as_slice())
            .execute(&mut *transaction)
            .await
            .unwrap();
        let started = Instant::now();
        self.store
            .commit_device_retirement(transaction, device, 100)
            .await
            .unwrap();
        started
    }
}

/// HTTPS replaces the QUIC lease and closes when the admitted device is revoked.
#[tokio::test]
async fn a_device_uses_the_https_control_carrier() {
    use infraternal_link::device_stream::{DeviceStream, admission_close_code};

    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let address = joined.quic_address().await.unwrap();
    let mut native = open_link(&endpoint, address, &floor).await.unwrap();
    let unsupported = infraternal_link::device_stream::DeviceStream::connect_mesh(
        server.device_carrier().await,
        &joined,
        &floor,
        DEVICE,
    )
    .await;
    assert!(unsupported.is_err());
    native.ping().await.unwrap();
    let mut web = infraternal_link::device_stream::DeviceStream::connect(
        server.device_carrier().await,
        &joined,
        &floor,
        DEVICE,
    )
    .await
    .unwrap();
    web.ping().await.unwrap();
    assert_eq!(close_code(&native).await, Some(REPLACED.into()));
    assert!(server.listeners.diagnostic_devices.holds(joined.host_id));
    server.retire_device(joined.host_id).await;
    let close = tokio::time::timeout(Duration::from_secs(1), web.wait_for_close()).await;
    assert_eq!(u32::from(close.unwrap().unwrap()), REVOKED);
    assert!(!server.listeners.diagnostic_devices.holds(joined.host_id));
    let refused =
        DeviceStream::connect_mesh(server.device_carrier().await, &joined, &floor, DEVICE)
            .await
            .err()
            .expect("a revoked device cannot reattach");
    assert_eq!(admission_close_code(&refused).map(u32::from), Some(REVOKED));
}

/// Supplies one coordinator operation plus a deliberately out-of-scope control call.
#[cfg(feature = "mesh")]
struct DeviceMeshFixture {
    /// Captures the admitted UUID and whether each request was allowed.
    result: tokio::sync::mpsc::Sender<(String, bool, bool)>,
}

#[cfg(feature = "mesh")]
impl infraternal_plugin_api::Plugin for DeviceMeshFixture {
    /// Recognize the fixture as the mesh lifecycle entry.
    fn descriptor(&self) -> &'static infraternal_plugin_api::PluginDescriptor {
        &infraternal_plugin_mesh::descriptor::DESCRIPTOR
    }

    /// Exercise the scoped node channel without a host actor or browser session.
    fn node_connected(
        &self,
        channel: Arc<dyn infraternal_plugin_api::node_channel::NodeChannel>,
    ) -> Option<infraternal_plugin_api::Operation<'static, ()>> {
        let result = self.result.clone();
        Some(Box::pin(async move {
            let refused = channel
                .call("host.facts.read", b"{}".to_vec())
                .await
                .is_err();
            let configured = channel
                .call("mesh.configure", br#"{"fixture":true}"#.to_vec())
                .await
                .is_ok_and(|reply| reply == br#"{"applied":true}"#);
            let _ = result
                .send((channel.id().to_owned(), refused, configured))
                .await;
        }))
    }

    /// This fixture accepts no generic socket work.
    fn run(
        &self,
        _: Arc<dyn infraternal_plugin_api::SocketHost>,
        _: tokio::sync::mpsc::Receiver<bytes::Bytes>,
        _: infraternal_plugin_api::ReplySender,
        _: infraternal_plugin_api::SubscriptionRegistry,
    ) -> infraternal_plugin_api::Operation<'static, ()> {
        Box::pin(async {})
    }
}

/// A device's saved enrollment reconnects with its own key after a restart, and
/// no other key or altered record passes the join's checks (#580).
#[tokio::test]
async fn a_stored_device_enrollment_reconnects_with_its_own_key_only() {
    let server = device_server().await;
    let signer = Arc::new(SoftwareP256::generate().unwrap());
    let invitation = server.invitation(signer.as_ref()).await;
    let joined = infraternal_link::join::join(invitation, Arc::clone(&signer) as _)
        .await
        .unwrap();
    let record = joined.to_stored().unwrap();
    assert!(!String::from_utf8_lossy(&record).contains("token"));

    let restored = Joined::restore(&record, Arc::clone(&signer) as _).unwrap();
    assert_eq!(restored.host_id, joined.host_id);
    assert_eq!(restored.identity.chain, joined.identity.chain);
    assert_eq!(restored.ca, joined.ca);
    assert_eq!(restored.server_name, joined.server_name);
    assert_eq!(restored.public_origin, joined.public_origin);
    assert_eq!(restored.endpoint, joined.endpoint);
    let carrier = server.device_carrier().await;
    let mut link = infraternal_link::device_stream::DeviceStream::connect(
        carrier,
        &restored,
        &ServerLeafFloor::default(),
        DEVICE,
    )
    .await
    .unwrap();
    link.ping().await.unwrap();

    let other = Arc::new(SoftwareP256::generate().unwrap());
    assert_eq!(
        Joined::restore(&record, other).err(),
        Some(JoinError::Stored)
    );
    let mut altered: Value = serde_json::from_slice(&record).unwrap();
    altered["public_origin"] = "http://auth.example.test".into();
    assert_eq!(
        Joined::restore(
            &serde_json::to_vec(&altered).unwrap(),
            Arc::clone(&signer) as _
        )
        .err(),
        Some(JoinError::Stored)
    );
    let mut foreign: Value = serde_json::from_slice(&record).unwrap();
    foreign["ca_der"] = foreign["certificate_der"].clone();
    assert_eq!(
        Joined::restore(&serde_json::to_vec(&foreign).unwrap(), signer).err(),
        Some(JoinError::Stored)
    );
    server.https_task.abort();
}

/// A joined device's mesh stream reaches only the mesh coordinator: the server hands its one
/// `Configure` action to the mesh plugin with the device's host id, and the stream then closes
/// as unavailable, because this fixture coordinator offers nothing more. Needs `mesh`, like
/// [`DeviceMeshFixture`] and `DeviceServer::hosts`.
#[cfg(feature = "mesh")]
#[tokio::test]
async fn a_device_negotiates_only_the_mesh_coordinator() {
    use infraternal_link::device_stream::{DeviceMeshAction, DeviceStream};
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let (result, mut observed) = tokio::sync::mpsc::channel(1);
    let plugins =
        crate::plugins::PluginRuntime::new(vec![Arc::new(DeviceMeshFixture { result })], "server");
    server.hosts.bind_plugins(&plugins).await.unwrap();
    let mut link = DeviceStream::connect_mesh(
        server.device_carrier().await,
        &joined,
        &ServerLeafFloor::default(),
        DEVICE,
    )
    .await
    .unwrap();
    // No relay wakes in this test; the sender stays alive so the stream stays open.
    let (_wake_sender, wakes) = tokio::sync::broadcast::channel(1);
    let finished = link.run_mesh(wakes, |action, input| async move {
        assert_eq!(action, DeviceMeshAction::Configure);
        assert_eq!(input, br#"{"fixture":true}"#);
        Some(br#"{"applied":true}"#.to_vec())
    });
    let close = tokio::time::timeout(Duration::from_secs(2), finished).await;
    assert_eq!(u32::from(close.unwrap().unwrap()), UNAVAILABLE);
    assert_eq!(
        observed.try_recv(),
        Ok((joined.host_id.to_string(), true, true))
    );
}

/// A QUIC client endpoint for `joined`'s identity, trusting only its CA.
fn device_endpoint(joined: &Joined) -> quinn::Endpoint {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        infraternal_link::quic::client_config_with_liveness(
            &joined.identity,
            std::slice::from_ref(&joined.ca),
            Duration::from_secs(15),
            Duration::from_secs(60),
        )
        .unwrap(),
    );
    endpoint
}

/// Dial and open a device link at `address`, holding the server leaf to `floor`.
async fn open_link(
    endpoint: &quinn::Endpoint,
    address: SocketAddr,
    floor: &ServerLeafFloor,
) -> io::Result<DeviceLink> {
    let connection = infraternal_link::quic::connect(endpoint, address, "localhost", floor).await?;
    DeviceLink::open(connection, DEVICE).await
}

/// The application close code that ended `link`, if the server closed it.
async fn close_code(link: &DeviceLink) -> Option<u64> {
    match tokio::time::timeout(Duration::from_secs(10), link.closed()).await {
        Ok(quinn::ConnectionError::ApplicationClosed(close)) => Some(close.error_code.into_inner()),
        _ => None,
    }
}

/// The happy path: approve, join over HTTPS, link over QUIC, ping; the
/// device is held as a device and never published as a host.
#[tokio::test]
async fn a_device_joins_and_holds_its_quic_link() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    assert_eq!(joined.mode, Mode::Device);
    let address = joined.quic_address().await.unwrap();
    assert_eq!(address, server.listeners.local_addr().unwrap());
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let mut link = open_link(&endpoint, address, &floor).await.unwrap();
    assert_eq!(link.server_caps(), 0, "the server offers a device nothing");
    link.ping().await.unwrap();
    assert!(server.listeners.diagnostic_devices.holds(joined.host_id));
    assert!(
        !server
            .listeners
            .diagnostic_hosts
            .online(joined.host_id)
            .await,
        "a device is never published where terminals, sessions or host calls look"
    );
    assert!(
        server
            .listeners
            .diagnostic_hosts
            .actor(joined.host_id)
            .await
            .is_none()
    );
    assert_eq!(
        floor.newest(),
        Some(
            infraternal_link::server_leaf_floor::not_before_seconds(
                &server.leaf.certificate.to_der().unwrap()
            )
            .unwrap()
        )
    );
}

/// Each request a host would serve is refused over the real link: the link
/// closes with REFUSED and nothing is answered first.
#[tokio::test]
async fn a_device_link_serves_nothing() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let session = [7u8; 16];
    let resume = [9u8; 32];
    let call = |action_id: &'static str| Frame::Call {
        call_id: 1,
        action_id,
        input_json: b"{}",
    };
    let refused: Vec<(&str, Frame<'_>)> = vec![
        (
            "terminal attach",
            Frame::AttachTerm {
                session_id: &session,
                last_out_seq: 0,
                last_in_seq: 0,
            },
        ),
        (
            "session resume",
            Frame::Resume {
                connection_id: &session,
                resume_token: &resume,
            },
        ),
        (
            "terminal input",
            Frame::Input {
                in_seq: 0,
                bytes: b"id\n",
            },
        ),
        ("login", call("terminal.login.revoke")),
        ("host facts", call("host.facts.read")),
        ("ssh", call("ssh.session.open")),
        ("mesh status", call("mesh.status")),
        ("mesh enrol", call("mesh.node.enroll")),
        ("transport standby", call("transport.standby")),
        (
            "subscription",
            Frame::Subscribe {
                sub_id: 1,
                filter_json: b"{}",
            },
        ),
        (
            "second hello",
            Frame::Hello {
                version: 1,
                caps: u64::MAX,
                client_info: DEVICE,
            },
        ),
    ];
    let step = Duration::from_secs(10);
    for (what, frame) in refused {
        let mut link = tokio::time::timeout(step, open_link(&endpoint, address, &floor))
            .await
            .unwrap_or_else(|_| panic!("{what}: dial timed out"))
            .unwrap();
        tokio::time::timeout(step, link.send(&frame))
            .await
            .unwrap_or_else(|_| panic!("{what}: send timed out"))
            .unwrap();
        let reply = tokio::time::timeout(step, link.next_frame())
            .await
            .unwrap_or_else(|_| panic!("{what}: the link stayed open"));
        assert!(reply.is_err(), "{what}: no reply");
        assert_eq!(close_code(&link).await, Some(REFUSED.into()), "{what}");
    }
    // A second stream (where a terminal would run) cannot even be opened:
    // the server's QUIC limits grant a client one bidirectional stream, the
    // control stream, and no unidirectional ones.
    let mut link = open_link(&endpoint, address, &floor).await.unwrap();
    let quiet = Duration::from_secs(1);
    assert!(
        tokio::time::timeout(quiet, link.connection().open_bi())
            .await
            .is_err(),
        "no credit for a second bidirectional stream"
    );
    assert!(
        tokio::time::timeout(quiet, link.connection().open_uni())
            .await
            .is_err(),
        "no credit for a unidirectional stream"
    );
    link.ping().await.unwrap();
    // A datagram (where app-window lanes would run) closes the link.
    let link = open_link(&endpoint, address, &floor).await.unwrap();
    link.connection()
        .send_datagram(bytes::Bytes::from_static(b"\x01"))
        .unwrap();
    assert_eq!(close_code(&link).await, Some(REFUSED.into()), "a datagram");
}

/// A server leaf rotation: the held link stays up; a redial takes the new
/// leaf and raises the floor; then a copy of the old leaf is refused, as the
/// infraternal agent refuses it (#559). The redial replaces the older link.
#[tokio::test]
async fn a_device_survives_a_server_leaf_rotation() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let mut held = open_link(&endpoint, address, &floor).await.unwrap();
    let old_floor = floor.newest().unwrap();

    let new = crate::server_leaf::issue(
        &server.material,
        "localhost",
        Some(&server.leaf.certificate),
        unix_now(),
    )
    .unwrap();
    server.listeners.install_server_leaf(&new).unwrap();
    held.ping()
        .await
        .expect("the held link survives the rotation");

    let mut redialed = open_link(&endpoint, address, &floor).await.unwrap();
    redialed.ping().await.unwrap();
    assert!(
        floor.newest().unwrap() > old_floor,
        "the new leaf raised the floor"
    );
    assert_eq!(
        close_code(&held).await,
        Some(REPLACED.into()),
        "one link per device"
    );
    assert!(server.listeners.diagnostic_devices.holds(joined.host_id));

    // A copy of the server's old state, serving the old leaf from elsewhere.
    let impostor = RemoteListeners::start(
        "127.0.0.1:0".parse().unwrap(),
        &server.leaf,
        std::slice::from_ref(server.material.issuer()),
        server.store.clone(),
        RemoteHosts::default(),
    )
    .await
    .unwrap();
    let refused = open_link(&endpoint, impostor.local_addr().unwrap(), &floor)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
    redialed.ping().await.unwrap();
}

/// A server whose leaf comes from another CA is refused in the handshake,
/// and so is an HTTPS join pinned to the wrong root.
#[tokio::test]
async fn a_device_refuses_a_wrong_ca() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let other = crate::ca::tests::test_material();
    let stranger_leaf =
        crate::server_leaf::issue(&other, "localhost", None, unix_now() - 60).unwrap();
    let stranger = RemoteListeners::start(
        "127.0.0.1:0".parse().unwrap(),
        &stranger_leaf,
        std::slice::from_ref(other.issuer()),
        server.store.clone(),
        RemoteHosts::default(),
    )
    .await
    .unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let refused = open_link(&endpoint, stranger.local_addr().unwrap(), &floor)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        floor.newest(),
        None,
        "nothing from a stranger is remembered"
    );

    // The join refuses an HTTPS server it cannot verify against its pin.
    let signer = Arc::new(SoftwareP256::generate().unwrap());
    let mut invitation = server.invitation(signer.as_ref()).await;
    invitation.https_der = Some(B64.encode(other.issuer().to_der().unwrap()));
    assert!(matches!(
        infraternal_link::join::join(invitation, signer).await,
        Err(JoinError::Network(_))
    ));
}

/// The join's HTTPS may also pin the server's exact HTTPS leaf, as the CLI's
/// partial-chain pin allows; the name is still checked.
#[tokio::test]
async fn a_device_joins_through_an_exactly_pinned_https_leaf() {
    let server = device_server().await;
    let signer = Arc::new(SoftwareP256::generate().unwrap());
    let mut invitation = server.invitation(signer.as_ref()).await;
    invitation.https_der = Some(B64.encode(server.leaf.certificate.to_der().unwrap()));
    let joined = infraternal_link::join::join(invitation, signer)
        .await
        .unwrap();
    assert_eq!(joined.mode, Mode::Device);

    // The same pin under another name is refused.
    let signer = Arc::new(SoftwareP256::generate().unwrap());
    let mut invitation = server.invitation(signer.as_ref()).await;
    invitation.https_der = Some(B64.encode(server.leaf.certificate.to_der().unwrap()));
    invitation.public_origin = format!("https://127.0.0.1:{}", server.https.port());
    assert!(matches!(
        infraternal_link::join::join(invitation, signer).await,
        Err(JoinError::Network(_))
    ));
}

/// The device's removal closes its held link at once (the revocation cut),
/// and its certificate is refused when it dials again.
#[tokio::test]
async fn removing_a_device_closes_its_link_at_once() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let mut link = open_link(&endpoint, address, &floor).await.unwrap();
    link.ping().await.unwrap();

    // The removal's own commit path (`retire_device`): revoke the row, then
    // commit through the revocation fence.
    let removed = server.retire_device(joined.host_id).await;
    assert_eq!(close_code(&link).await, Some(REVOKED.into()));
    let latency = removed.elapsed();
    assert!(latency < Duration::from_secs(1), "closed in {latency:?}");
    eprintln!("device removal to link close: {latency:?}");
    assert!(!server.listeners.diagnostic_devices.holds(joined.host_id));
    assert!(open_link(&endpoint, address, &floor).await.is_err());
}

/// POST a device's signed retirement request as the iPhone's Forget does (#726)
/// and return the status.
async fn ask_to_retire(
    server: &DeviceServer,
    request: &infraternal_link::join::RetirementRequest,
) -> StatusCode {
    let [_, _, high, low] = SOURCES
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .to_be_bytes();
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert!(
        request
            .url
            .ends_with(infraternal_link::local_retirement::PATH),
        "{}",
        request.url
    );
    request_from(
        &server.app,
        infraternal_link::local_retirement::PATH,
        body,
        None,
        "",
        std::net::IpAddr::from([127, high, low, 2]),
    )
    .await
    .status()
}

/// #726: two devices with the same name both survive a join; Forget on one, signed
/// by that device's own key, retires only its record and closes only its link. A
/// key cannot retire another device, and asking again after success still succeeds.
#[tokio::test]
async fn forgetting_a_device_retires_only_its_own_record() {
    use infraternal_link::join::retirement_request;
    let server = device_server().await;
    let (first, _) = server.joined_device().await;
    let (second, _) = server.joined_device().await;
    assert_ne!(first.host_id, second.host_id);
    let named: Vec<String> = sqlx::query_scalar(
        "SELECT hostname FROM remote_hosts WHERE mode='device' AND revoked_at IS NULL ORDER BY hostname",
    )
    .fetch_all(&server.pool)
    .await
    .unwrap();
    assert_eq!(named.len(), 2, "both devices are listed: {named:?}");
    let floor = ServerLeafFloor::default();
    let first_endpoint = device_endpoint(&first);
    let second_endpoint = device_endpoint(&second);
    let first_link = open_link(&first_endpoint, first.quic_address().await.unwrap(), &floor)
        .await
        .unwrap();
    let mut second_link = open_link(
        &second_endpoint,
        second.quic_address().await.unwrap(),
        &floor,
    )
    .await
    .unwrap();

    // The record cannot be signed for with another device's key.
    assert!(
        retirement_request(
            &first.to_stored().unwrap(),
            Arc::clone(&second.identity.signer),
            unix_now()
        )
        .is_err()
    );
    // The second device's key, naming the first device, is refused.
    let mut foreign: Value = serde_json::from_slice(&second.to_stored().unwrap()).unwrap();
    foreign["host_id"] = first.host_id.to_string().into();
    let forged = retirement_request(
        &serde_json::to_vec(&foreign).unwrap(),
        Arc::clone(&second.identity.signer),
        unix_now(),
    )
    .unwrap();
    assert_eq!(ask_to_retire(&server, &forged).await, StatusCode::FORBIDDEN);
    // A stale signature (older than the two-minute window) is refused too.
    let stale = retirement_request(
        &first.to_stored().unwrap(),
        Arc::clone(&first.identity.signer),
        unix_now() - 600,
    )
    .unwrap();
    assert_eq!(ask_to_retire(&server, &stale).await, StatusCode::FORBIDDEN);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM remote_hosts WHERE mode='device' AND revoked_at IS NULL",
    )
    .fetch_one(&server.pool)
    .await
    .unwrap();
    assert_eq!(live, 2, "a refused request retired something");

    // The first device forgets itself.
    let own = retirement_request(
        &first.to_stored().unwrap(),
        Arc::clone(&first.identity.signer),
        unix_now(),
    )
    .unwrap();
    assert_eq!(ask_to_retire(&server, &own).await, StatusCode::NO_CONTENT);
    assert_eq!(close_code(&first_link).await, Some(REVOKED.into()));
    let revoked = |host: Uuid| {
        let pool = server.pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT revoked_at IS NOT NULL FROM remote_hosts WHERE id=?",
            )
            .bind(host.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert!(revoked(first.host_id).await);
    assert!(
        !revoked(second.host_id).await,
        "the other device was retired"
    );
    second_link.ping().await.unwrap();
    assert!(
        open_link(&first_endpoint, first.quic_address().await.unwrap(), &floor)
            .await
            .is_err()
    );
    let audit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mesh_audit WHERE action='remote.device.forget'")
            .fetch_one(&server.pool)
            .await
            .unwrap();
    assert_eq!(audit, 1);

    // A Forget whose reply was lost asks again and still finishes.
    let again = retirement_request(
        &first.to_stored().unwrap(),
        Arc::clone(&first.identity.signer),
        unix_now(),
    )
    .unwrap();
    assert_eq!(ask_to_retire(&server, &again).await, StatusCode::NO_CONTENT);
    assert!(!revoked(second.host_id).await);
    server.https_task.abort();
}

/// Whether `host`'s `remote_hosts` row is revoked.
async fn host_revoked(server: &DeviceServer, host: Uuid) -> bool {
    sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM remote_hosts WHERE id=?")
        .bind(host.as_bytes().as_slice())
        .fetch_one(&server.pool)
        .await
        .unwrap()
}

/// The SHA-256 fingerprint the ledger keys a joined device's certificate by.
fn leaf_fingerprint(joined: &Joined) -> Vec<u8> {
    aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        joined.identity.chain[0].as_ref(),
    )
    .as_ref()
    .to_vec()
}

/// #726 review: a phone left alone longer than its seven-day certificate lives
/// must still be able to forget itself, because the request can only take access
/// away. An expired certificate retires its device (204).
#[tokio::test]
async fn an_expired_certificate_still_retires_its_device() {
    use infraternal_link::join::retirement_request;
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let now = unix_now();
    // The ledger's window is what the server reads: move it a week into the past.
    sqlx::query("UPDATE remote_certificates SET not_before=?, not_after=? WHERE fingerprint=?")
        .bind(now - 2 * 604_800)
        .bind(now - 604_800)
        .bind(leaf_fingerprint(&joined))
        .execute(&server.pool)
        .await
        .unwrap();
    let request = retirement_request(
        &joined.to_stored().unwrap(),
        Arc::clone(&joined.identity.signer),
        now,
    )
    .unwrap();
    assert_eq!(
        ask_to_retire(&server, &request).await,
        StatusCode::NO_CONTENT
    );
    assert!(host_revoked(&server, joined.host_id).await);
    server.https_task.abort();
}

/// #726 review: a device cannot retire itself with a certificate the server would
/// not admit for other reasons, nor with the host-only "unfinished" form (#713).
/// Each is refused (403) and retires nothing; the device still retires itself
/// once the certificate is usable again.
#[tokio::test]
async fn a_device_cannot_retire_itself_with_an_unusable_certificate() {
    use infraternal_link::join::retirement_request;
    use infraternal_link::local_retirement::{Request, transcript};
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let fingerprint = leaf_fingerprint(&joined);
    let stored = joined.to_stored().unwrap();
    let signer = || Arc::clone(&joined.identity.signer);
    let (not_before, not_after): (i64, i64) =
        sqlx::query_as("SELECT not_before, not_after FROM remote_certificates WHERE fingerprint=?")
            .bind(fingerprint.as_slice())
            .fetch_one(&server.pool)
            .await
            .unwrap();

    // Not yet valid: the window starts an hour from now.
    let now = unix_now();
    sqlx::query("UPDATE remote_certificates SET not_before=?, not_after=? WHERE fingerprint=?")
        .bind(now + 3_600)
        .bind(now + 3_600 + 604_800)
        .bind(fingerprint.as_slice())
        .execute(&server.pool)
        .await
        .unwrap();
    let early = retirement_request(&stored, signer(), now).unwrap();
    assert_eq!(ask_to_retire(&server, &early).await, StatusCode::FORBIDDEN);
    assert!(
        !host_revoked(&server, joined.host_id).await,
        "a not-yet-valid certificate retired it"
    );
    sqlx::query("UPDATE remote_certificates SET not_before=?, not_after=? WHERE fingerprint=?")
        .bind(not_before)
        .bind(not_after)
        .bind(fingerprint.as_slice())
        .execute(&server.pool)
        .await
        .unwrap();

    // Revoked on its own (an old certificate after a rotation) while the device stays.
    sqlx::query("UPDATE remote_certificates SET revoked_at=? WHERE fingerprint=?")
        .bind(unix_now())
        .bind(fingerprint.as_slice())
        .execute(&server.pool)
        .await
        .unwrap();
    let revoked = retirement_request(&stored, signer(), unix_now()).unwrap();
    assert_eq!(
        ask_to_retire(&server, &revoked).await,
        StatusCode::FORBIDDEN
    );
    assert!(
        !host_revoked(&server, joined.host_id).await,
        "a revoked certificate retired it"
    );
    sqlx::query("UPDATE remote_certificates SET revoked_at=NULL WHERE fingerprint=?")
        .bind(fingerprint.as_slice())
        .execute(&server.pool)
        .await
        .unwrap();

    // The host-only unfinished form, correctly signed under its own label.
    let valid = retirement_request(&stored, signer(), unix_now()).unwrap();
    let mut unfinished: Request = serde_json::from_slice(&valid.body).unwrap();
    unfinished.unfinished = true;
    unfinished.signature = joined
        .identity
        .signer
        .sign(&transcript(&unfinished))
        .unwrap();
    let unfinished = infraternal_link::join::RetirementRequest {
        url: valid.url.clone(),
        body: serde_json::to_vec(&unfinished).unwrap(),
    };
    assert_eq!(
        ask_to_retire(&server, &unfinished).await,
        StatusCode::FORBIDDEN
    );
    assert!(
        !host_revoked(&server, joined.host_id).await,
        "an unfinished request retired a device"
    );
    let audit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mesh_audit WHERE action='remote.device.forget'")
            .fetch_one(&server.pool)
            .await
            .unwrap();
    assert_eq!(audit, 0, "a refused request was audited as a forget");

    // The same device, with its certificate usable again, retires itself.
    assert_eq!(ask_to_retire(&server, &valid).await, StatusCode::NO_CONTENT);
    assert!(host_revoked(&server, joined.host_id).await);
    server.https_task.abort();
}

/// A certificate revoked on its own (an old one after a rotation) closes its
/// link within the recheck period.
#[tokio::test]
async fn a_revoked_certificate_closes_its_link_within_the_recheck() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let link = open_link(&endpoint, address, &floor).await.unwrap();
    let fingerprint = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        joined.identity.chain[0].as_ref(),
    );
    sqlx::query("UPDATE remote_certificates SET revoked_at=? WHERE fingerprint=?")
        .bind(unix_now())
        .bind(fingerprint.as_ref())
        .execute(&server.pool)
        .await
        .unwrap();
    let revoked = Instant::now();
    assert_eq!(close_code(&link).await, Some(REVOKED.into()));
    let latency = revoked.elapsed();
    assert!(
        latency <= crate::remote_device_link::RECHECK + Duration::from_millis(500),
        "closed in {latency:?}"
    );
}

/// A link closes when its certificate's validity ends.
#[tokio::test]
async fn an_expiring_certificate_closes_its_link() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    // The ledger's validity window is what admission reads, and it is always
    // exactly seven days long: move the whole window so it ends in 2 s.
    let fingerprint = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        joined.identity.chain[0].as_ref(),
    );
    let ends = unix_now() + 2;
    sqlx::query("UPDATE remote_certificates SET not_before=?, not_after=? WHERE fingerprint=?")
        .bind(ends - 604_800)
        .bind(ends)
        .bind(fingerprint.as_ref())
        .execute(&server.pool)
        .await
        .unwrap();
    let link = open_link(&endpoint, address, &floor).await.unwrap();
    assert_eq!(close_code(&link).await, Some(EXPIRED.into()));
    assert!(unix_now() >= ends);
}

/// Measurement, not a gate (run with `--ignored --nocapture`): HTTPS join
/// time, QUIC handshake plus Hello time, Ping round trip, and the memory one
/// held device link costs (server and client together in this process).
#[tokio::test]
#[ignore = "measurement: run on purpose"]
async fn device_link_numbers() {
    /// Resident set size of this process, in bytes.
    fn rss() -> u64 {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
        pages * 4096
    }
    /// The p50 and p95 of `samples`, in microseconds.
    fn percentiles(samples: &mut [Duration]) -> (u128, u128) {
        samples.sort();
        // Nearest rank, in whole percent, so no float casts are needed.
        let at = |percent: usize| samples[(samples.len() - 1) * percent / 100].as_micros();
        (at(50), at(95))
    }
    let server = device_server().await;
    let mut joins = Vec::new();
    let mut devices = Vec::new();
    for _ in 0..100 {
        let (joined, took) = server.joined_device().await;
        joins.push(took);
        devices.push(joined);
    }
    let address = devices[0].quic_address().await.unwrap();
    let endpoint = device_endpoint(&devices[0]);
    let floor = ServerLeafFloor::default();
    let mut handshakes = Vec::new();
    let mut hellos = Vec::new();
    let mut pings = Vec::new();
    for _ in 0..50 {
        let started = Instant::now();
        let connection = infraternal_link::quic::connect(&endpoint, address, "localhost", &floor)
            .await
            .unwrap();
        handshakes.push(started.elapsed());
        let mut link = DeviceLink::open(connection, DEVICE).await.unwrap();
        hellos.push(started.elapsed());
        for _ in 0..5 {
            pings.push(link.ping().await.unwrap());
        }
        drop(link);
    }
    // Memory: hold one link per device, many devices, all from one client
    // endpoint (one socket, as one phone would have), and compare RSS. The
    // delta is both ends of each link: the server's and the client's.
    let configs: Vec<_> = devices
        .iter()
        .map(|joined| {
            infraternal_link::quic::client_config_with_liveness(
                &joined.identity,
                std::slice::from_ref(&joined.ca),
                Duration::from_secs(15),
                Duration::from_secs(60),
            )
            .unwrap()
        })
        .collect();
    // sleep: let the links dropped above finish closing before the baseline.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = rss();
    let mut held = Vec::new();
    for config in configs {
        let connection = endpoint
            .connect_with(config, address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut link = DeviceLink::open(connection, DEVICE).await.unwrap();
        link.ping().await.unwrap();
        held.push(link);
    }
    let after = rss();
    assert_eq!(server.listeners.diagnostic_devices.len(), devices.len());
    let (join50, join95) = percentiles(&mut joins);
    let (hs50, hs95) = percentiles(&mut handshakes);
    let (hello50, hello95) = percentiles(&mut hellos);
    let (ping50, ping95) = percentiles(&mut pings);
    eprintln!(
        "DEVICE-NUMBERS joins={} join_p50_us={join50} join_p95_us={join95} \
         dials={} quic_handshake_p50_us={hs50} quic_handshake_p95_us={hs95} \
         handshake_plus_hello_p50_us={hello50} handshake_plus_hello_p95_us={hello95} \
         ping_p50_us={ping50} ping_p95_us={ping95} held_links={} \
         rss_delta_bytes={} rss_per_link_bytes={}",
        joins.len(),
        handshakes.len(),
        held.len(),
        after.saturating_sub(before),
        after.saturating_sub(before) / u64::try_from(held.len()).unwrap()
    );
}

/// The join's verified certificate is exactly what the server stored for
/// the device, so the link's fingerprint admission matches the join.
#[tokio::test]
async fn the_joined_certificate_is_the_stored_one() {
    let server = device_server().await;
    let (joined, took) = server.joined_device().await;
    assert!(took < Duration::from_secs(10));
    let leaf: &CertificateDer<'_> = &joined.identity.chain[0];
    let fingerprint = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, leaf.as_ref());
    let stored: (String, Option<i64>) = sqlx::query_as(
        "SELECT key_algorithm, execution_uid FROM remote_certificates WHERE fingerprint=?",
    )
    .bind(fingerprint.as_ref())
    .fetch_one(&server.pool)
    .await
    .unwrap();
    assert_eq!(stored, ("p256".to_owned(), None));
}

/// A device removed between its admission and its signal's registration is
/// refused by the second ledger read; it does not keep a link for a recheck
/// period (J1242 F2).
#[tokio::test]
async fn a_removal_between_admission_and_registration_is_caught() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let leaf: &CertificateDer<'_> = &joined.identity.chain[0];
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, leaf.as_ref());
    let fingerprint: [u8; 32] = digest.as_ref().try_into().unwrap();
    let authority = crate::remote_device_link::admit(&server.store, &fingerprint)
        .await
        .unwrap();
    // The removal lands in the gap: no signal is registered yet, so nothing
    // is cut; only the ledger knows.
    sqlx::query("UPDATE remote_hosts SET revoked_at=? WHERE id=?")
        .bind(unix_now())
        .bind(joined.host_id.as_bytes().as_slice())
        .execute(&server.pool)
        .await
        .unwrap();
    assert_eq!(
        crate::remote_device_link::watch_admitted(&server.store, &authority, &fingerprint)
            .await
            .err(),
        Some(NotAdmitted::Refused)
    );
}

/// What the device's reconnect loop saw, in order.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// A link was opened and answered a Ping.
    Held,
    /// The held link ended; the server's close code, if it sent one.
    Ended(Option<u64>),
}

/// The next thing the device saw, within a bound well past every deadline.
async fn next_seen(seen: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>) -> Seen {
    tokio::time::timeout(Duration::from_secs(20), seen.recv())
        .await
        .expect("the device saw nothing for 20 s")
        .expect("the device's reconnect loop is gone")
}

/// A ledger read that stalls past its deadline closes the link as
/// UNAVAILABLE, never as REVOKED, and the device's own reconnect loop gets its
/// link back once the store answers again.
#[tokio::test]
async fn a_stalled_ledger_closes_unavailable_and_the_device_redials() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let (events, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let device = infraternal_link::supervisor::run(|up| {
        let (endpoint, floor, events) = (&endpoint, &floor, events.clone());
        async move {
            let mut link = open_link(endpoint, address, floor).await?;
            link.ping().await?;
            up.send_replace(true);
            let _ = events.send(Seen::Held);
            let _ = events.send(Seen::Ended(match link.closed().await {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    Some(close.error_code.into_inner())
                }
                _ => None,
            }));
            Ok(())
        }
    });
    let script = async {
        assert_eq!(next_seen(&mut seen).await, Seen::Held);
        // The fixture's pool has one connection: holding it stalls every read.
        let stalled = server.pool.acquire().await.unwrap();
        assert_eq!(
            next_seen(&mut seen).await,
            Seen::Ended(Some(UNAVAILABLE.into()))
        );
        drop(stalled);
        assert_eq!(next_seen(&mut seen).await, Seen::Held);
        assert!(server.listeners.diagnostic_devices.holds(joined.host_id));
    };
    tokio::select! {
        result = device => panic!("the reconnect loop returned: {result:?}"),
        () = script => {}
    }
}

/// A ledger read that fails (here its table is missing) is not an answer about
/// the device: UNAVAILABLE, and the same certificate links again afterwards.
#[tokio::test]
async fn a_failing_ledger_is_not_a_revocation() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let link = open_link(&endpoint, address, &floor).await.unwrap();
    sqlx::query("ALTER TABLE remote_certificates RENAME TO remote_certificates_away")
        .execute(&server.pool)
        .await
        .unwrap();
    assert_eq!(close_code(&link).await, Some(UNAVAILABLE.into()));
    sqlx::query("ALTER TABLE remote_certificates_away RENAME TO remote_certificates")
        .execute(&server.pool)
        .await
        .unwrap();
    open_link(&endpoint, address, &floor)
        .await
        .unwrap()
        .ping()
        .await
        .unwrap();
}

/// A server with no room to watch one more device says so; it does not tell
/// the device it was revoked.
#[tokio::test]
async fn a_full_signal_list_is_not_a_revocation() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let _others: Vec<_> = (0..10_000u128)
        .map(|other| {
            server
                .store
                .1
                .register(
                    Uuid::from_u128(1 << 100 | other),
                    crate::remote_device_link::DEVICE_EPOCH_UID,
                )
                .unwrap()
        })
        .collect();
    // The server closes before its Hello, so the dial itself may succeed.
    let connection = infraternal_link::quic::connect(&endpoint, address, "localhost", &floor)
        .await
        .unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(10), connection.closed())
        .await
        .unwrap();
    assert!(
        matches!(&closed, quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code.into_inner() == u64::from(UNAVAILABLE)),
        "{closed:?}"
    );
}

/// A stall during the admission's second ledger read is UNAVAILABLE too.
#[tokio::test]
async fn a_stalled_admission_is_unavailable_not_refused() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let leaf: &CertificateDer<'_> = &joined.identity.chain[0];
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, leaf.as_ref());
    let fingerprint: [u8; 32] = digest.as_ref().try_into().unwrap();
    let authority = crate::remote_device_link::admit(&server.store, &fingerprint)
        .await
        .unwrap();
    let _stalled = server.pool.acquire().await.unwrap();
    assert_eq!(
        crate::remote_device_link::watch_admitted(&server.store, &authority, &fingerprint)
            .await
            .err(),
        Some(NotAdmitted::Unavailable)
    );
}

/// Take the fixture's only database connection and wait until the held link's
/// recheck is stuck behind it.
async fn stall_rechecks(server: &DeviceServer) -> sqlx::pool::PoolConnection<sqlx::Sqlite> {
    let connection = server.pool.acquire().await.unwrap();
    // sleep: two recheck periods, so a recheck is in flight and waiting for the connection.
    tokio::time::sleep(crate::remote_device_link::RECHECK * 2).await;
    connection
}

/// Pings are answered while a recheck waits for the ledger.
#[tokio::test]
async fn a_stalled_recheck_does_not_delay_pings() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let mut link = open_link(&endpoint, address, &floor).await.unwrap();
    let _stalled = stall_rechecks(&server).await;
    for _ in 0..5 {
        let round_trip = link.ping().await.unwrap();
        assert!(round_trip < Duration::from_secs(1), "{round_trip:?}");
    }
}

/// A removal's cut closes the link at once while a recheck waits for the
/// ledger.
#[tokio::test]
async fn a_removal_closes_the_link_during_a_stalled_recheck() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let link = open_link(&endpoint, address, &floor).await.unwrap();
    let _stalled = stall_rechecks(&server).await;
    // Every removal cuts before it commits, and the commit needs the store.
    let removed = Instant::now();
    let _cut = server.store.1.cut(joined.host_id).unwrap();
    assert_eq!(close_code(&link).await, Some(REVOKED.into()));
    let latency = removed.elapsed();
    assert!(latency < Duration::from_secs(1), "closed in {latency:?}");
    eprintln!("removal during a stalled recheck, to link close: {latency:?}");
}

/// #1097: cutting the link's own certificate (the old one after an identity
/// rotation commits) closes the link at once, without waiting for a recheck,
/// which is held stuck behind the ledger here.
#[tokio::test]
async fn a_certificate_cut_closes_the_link_during_a_stalled_recheck() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let link = open_link(&endpoint, address, &floor).await.unwrap();
    let fingerprint: [u8; 32] = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        joined.identity.chain[0].as_ref(),
    )
    .as_ref()
    .try_into()
    .unwrap();
    let _stalled = stall_rechecks(&server).await;
    let revoked = Instant::now();
    assert_eq!(
        server
            .store
            .1
            .cut_certificates(joined.host_id, &[fingerprint]),
        1
    );
    assert_eq!(close_code(&link).await, Some(REVOKED.into()));
    let latency = revoked.elapsed();
    assert!(latency < Duration::from_secs(1), "closed in {latency:?}");
    eprintln!("certificate cut during a stalled recheck, to link close: {latency:?}");
}

/// #1097: a link whose certificate is cut while it is still in its Hello
/// closes with `REVOKED` and never takes the device's registry slot, so the
/// live link held there (the superseding certificate's, stood in for here)
/// is not replaced. The cut lands after the link's admission check passed
/// (held there by the admission pause), so only the check `serve` runs
/// before registering can see it.
#[tokio::test]
async fn a_link_cut_during_its_hello_never_replaces_the_live_link() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let fingerprint: [u8; 32] = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        joined.identity.chain[0].as_ref(),
    )
    .as_ref()
    .try_into()
    .unwrap();
    let mut live = server.listeners.diagnostic_devices.stand_in(joined.host_id);
    let pause = Arc::new(crate::remote_guard::PublicationPause::default());
    *server.store.1.admission_pause.lock().unwrap() = Some(pause.clone());
    let connection = infraternal_link::quic::connect(&endpoint, address, "localhost", &floor)
        .await
        .unwrap();
    // Admitted and watched, its check passed, and no Hello sent yet.
    tokio::time::timeout(Duration::from_secs(10), pause.committed.notified())
        .await
        .expect("the connection was never admitted and watched");
    assert_eq!(
        server
            .store
            .1
            .cut_certificates(joined.host_id, &[fingerprint]),
        1
    );
    pause.release.notify_one();
    // Send the Hello on a raw control stream, not through DeviceLink::open:
    // every client-side close (a dropped DeviceLink, or open's own error
    // path) makes the connection report LocallyClosed, even after the
    // server's close arrived, which would hide the server's code. Nothing
    // here closes the connection, so what ends it is the server.
    let cut = Instant::now();
    let sent = async {
        let (send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
        let control = NativeChannel::control(send, receive)?;
        Transmit::default()
            .send(
                &control,
                0,
                &Frame::Hello {
                    version: 1,
                    caps: infraternal_link::device::DEVICE_CAPS,
                    client_info: DEVICE,
                },
            )
            .await?;
        Ok::<_, io::Error>(control)
    }
    .await;
    let hello = sent.as_ref().map(|_| ()).map_err(io::Error::kind);
    // `Err(Elapsed)` here means nothing closed the connection within 10 s.
    let ended = tokio::time::timeout(Duration::from_secs(10), connection.closed()).await;
    let ended_after = cut.elapsed();
    drop(sent);
    let replaced = live.try_recv();
    let code = match &ended {
        Ok(quinn::ConnectionError::ApplicationClosed(close)) => Some(close.error_code.into_inner()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(REVOKED.into()),
        "the connection ended with {ended:?} after {ended_after:?}; the Hello gave {hello:?}; \
         the live link saw {replaced:?}"
    );
    assert_eq!(
        replaced,
        Err(tokio::sync::oneshot::error::TryRecvError::Empty),
        "the cut link replaced the live link"
    );
}

/// #1097: a cut of another certificate of the same device (one it rotated
/// away from) leaves the link that holds the current certificate up.
#[tokio::test]
async fn cutting_another_certificate_keeps_the_device_link() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    let mut link = open_link(&endpoint, address, &floor).await.unwrap();
    link.ping().await.unwrap();
    assert_eq!(
        server
            .store
            .1
            .cut_certificates(joined.host_id, &[[0x5a; 32]]),
        0
    );
    link.ping().await.unwrap();
}

/// The certificate's `notAfter` closes the link on time while a recheck waits
/// for the ledger.
#[tokio::test]
async fn expiry_closes_the_link_during_a_stalled_recheck() {
    let server = device_server().await;
    let (joined, _) = server.joined_device().await;
    let address = joined.quic_address().await.unwrap();
    let endpoint = device_endpoint(&joined);
    let floor = ServerLeafFloor::default();
    // As in the expiry test: move the whole seven-day window to end soon, but
    // late enough to stall a recheck first and well before its 5 s deadline.
    let fingerprint = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        joined.identity.chain[0].as_ref(),
    );
    let ends = unix_now() + 3;
    sqlx::query("UPDATE remote_certificates SET not_before=?, not_after=? WHERE fingerprint=?")
        .bind(ends - 604_800)
        .bind(ends)
        .bind(fingerprint.as_ref())
        .execute(&server.pool)
        .await
        .unwrap();
    let link = open_link(&endpoint, address, &floor).await.unwrap();
    let _stalled = stall_rechecks(&server).await;
    assert_eq!(close_code(&link).await, Some(EXPIRED.into()));
    assert!(unix_now() >= ends);
    let late = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .saturating_sub(Duration::from_secs(ends.try_into().unwrap()));
    assert!(
        late < Duration::from_secs(1),
        "closed {late:?} after notAfter"
    );
    eprintln!("expiry during a stalled recheck, close after notAfter: {late:?}");
}
