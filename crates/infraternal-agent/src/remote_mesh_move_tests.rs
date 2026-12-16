//! Proves the move of a web-port device onto the server's mesh address and back
//! (#1086): the real link loop against a real web port (outer TLS, `WebSocket`,
//! leg-B mutual TLS) that announces the link listener's port, and the real QUIC
//! listener fixture standing in for the server's mesh address.
use super::*;

/// How long any one step of a move may take here. Generous: this proves what
/// happens, not how fast; latency belongs to the perf VM.
const STEP: Duration = Duration::from_secs(10);

/// What the web-port fixture saw, numbered by link.
#[derive(Debug, PartialEq, Eq)]
enum WebPortEvent {
    /// Link `n` sent its Hello and was answered.
    Admitted(usize),
    /// Link `n` closed.
    Closed(usize),
}

/// A web port that admits every link the device makes, answers its Hello with
/// `hello_caps`, and announces `mesh_port` as the link listener's port on the
/// control stream, as the server's `/remote/agent` does.
struct WebPort {
    /// The origin the device dials.
    origin: String,
    /// The CA the origin's HTTPS certificate comes from.
    https_root: openssl::x509::X509,
    /// Admissions and closes, in order.
    events: tokio::sync::mpsc::UnboundedReceiver<WebPortEvent>,
    /// The accept loop.
    task: tokio::task::JoinHandle<()>,
}

impl WebPort {
    /// Serve the web port with leg-B `server` trusted by `roots`.
    async fn start(
        server: &remote_tls::Identity,
        roots: &[openssl::x509::X509],
        mesh_port: u16,
        hello_caps: u64,
        announce_stream: u32,
    ) -> Self {
        let public_ca = root();
        let public = leaf(&public_ca, true);
        let mut outer = openssl::ssl::SslAcceptor::mozilla_intermediate_v5(
            openssl::ssl::SslMethod::tls_server(),
        )
        .unwrap();
        outer.set_private_key(&public.key).unwrap();
        outer.set_certificate(&public.certificate).unwrap();
        let outer = outer.build();
        let inner = Arc::new(remote_tls::server_config(server, roots).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let (events, received) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut links = tokio::task::JoinSet::new();
            for index in 0.. {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let outer = outer.clone();
                let inner = inner.clone();
                let events = events.clone();
                links.spawn(async move {
                    let ssl = openssl::ssl::Ssl::new(outer.context()).unwrap();
                    let mut tls = tokio_openssl::SslStream::new(ssl, socket).unwrap();
                    if std::pin::Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }
                    let Ok(socket) = tokio_tungstenite::accept_async(tls).await else {
                        return;
                    };
                    let carrier =
                        crate::remote_websocket::WebSocketCarrier::new(socket).into_carrier();
                    let Ok(connection) = remote_tls::accept_over(carrier, &inner).await else {
                        return;
                    };
                    announce(
                        &connection.channel,
                        mesh_port,
                        hello_caps,
                        announce_stream,
                        || {
                            let _ = events.send(WebPortEvent::Admitted(index));
                        },
                    )
                    .await;
                    let _ = events.send(WebPortEvent::Closed(index));
                });
            }
        });
        Self {
            origin,
            https_root: public_ca.certificate,
            events: received,
            task,
        }
    }

    /// The next thing the web port saw, within [`STEP`].
    async fn next(&mut self, what: &str) -> WebPortEvent {
        tokio::time::timeout(STEP, self.events.recv())
            .await
            .unwrap_or_else(|_| panic!("{what}"))
            .unwrap()
    }

    /// A device identity that links only over this web port, as one enrolled
    /// with a server without `--remote-listen` (#1053).
    fn device(&self, ca: &remote_tls::Identity) -> RemoteIdentity {
        let mut device = identity(ca, "127.0.0.1:9".parse().unwrap());
        device.endpoint = None;
        device.public_origin = Some(self.origin.clone());
        device.https_root = Some(self.https_root.clone());
        device
    }
}

impl Drop for WebPort {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Answer a web-port link's Hello, announce the mesh link port as the server
/// does, and read until the link closes.
async fn announce<C: crate::channel::Channel>(
    channel: &C,
    mesh_port: u16,
    hello_caps: u64,
    stream: u32,
    admitted: impl FnOnce(),
) {
    let mut receive = Receive::default();
    let Ok(first) = receive.next(channel).await else {
        return;
    };
    assert!(matches!(first.frame, Frame::Hello { .. }));
    let hello = Frame::Hello {
        version: 1,
        caps: hello_caps,
        client_info: "fixture",
    };
    Transmit::default().send(channel, 0, &hello).await.unwrap();
    let port = format!(r#"{{"port":{mesh_port}}}"#);
    let call = Frame::Call {
        call_id: 1086,
        action_id: "transport.server.link_port",
        input_json: port.as_bytes(),
    };
    Transmit::default()
        .send(channel, stream, &call)
        .await
        .unwrap();
    admitted();
    while receive.next(channel).await.is_ok() {}
}

/// Wait until the device reports its link on the mesh at `address`.
async fn on_mesh_at(registry: &crate::plugin_control::Registry, address: SocketAddr) {
    tokio::time::timeout(STEP, async {
        loop {
            let link = status(registry).await;
            if link.kind == ServerLinkKind::Mesh
                && link.reason == ServerLinkReason::MeshProven
                && link.endpoint == Some(address)
            {
                return;
            }
            // sleep: poll the reported link while the loop works.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the link never moved onto the mesh at {address}"));
}

/// Wait for the mesh listener's next admitted link.
async fn mesh_admitted(server: &mut Server, what: &str) -> Accepted {
    tokio::time::timeout(STEP, server.accepted.recv())
        .await
        .unwrap_or_else(|_| panic!("{what}"))
        .unwrap()
}

/// A device that links over the web port moves onto the server's mesh address
/// once the mesh proposes the address and the web port has announced the port:
/// the mesh link is admitted and proven, and the web-port link closes.
#[tokio::test]
async fn a_web_port_device_moves_onto_the_mesh() {
    let ca = root();
    let roots = std::slice::from_ref(&ca.certificate);
    let leg_b = leaf(&ca, true);
    let mut server = Server::new(&leg_b, roots, "127.0.0.1:0".parse().unwrap());
    let mesh = server.endpoint.local_addr().unwrap();
    let mut web = WebPort::start(&leg_b, roots, mesh.port(), 0, 0).await;
    let registry = registry();
    let (supervisor, _directory) = supervise(web.device(&ca), &registry);
    assert_eq!(
        web.next("the device links over the web port first").await,
        WebPortEvent::Admitted(0)
    );
    until(
        &registry,
        ServerLinkKind::Fallback,
        ServerLinkReason::MeshUnavailable,
    )
    .await;
    assert_eq!(server.connections(), 0, "no mesh address yet, no mesh dial");
    // The address arrives after the port.
    preference(&registry, Some(mesh.ip())).await;
    let _active = mesh_admitted(&mut server, "the device dials the mesh address").await;
    on_mesh_at(&registry, mesh).await;
    assert_eq!(
        web.next("the web-port link closes once the mesh carries the link")
            .await,
        WebPortEvent::Closed(0)
    );
    supervisor.abort();
    let _ = supervisor.await;
}

/// A mesh link that stops answering hands the link back to the web port at
/// once, and the device moves onto the mesh again once it answers.
#[tokio::test]
async fn a_silent_mesh_falls_back_to_the_web_port_and_returns() {
    let ca = root();
    let roots = std::slice::from_ref(&ca.certificate);
    let leg_b = leaf(&ca, true);
    let mut server = Server::new(&leg_b, roots, "127.0.0.1:0".parse().unwrap());
    let mesh = server.endpoint.local_addr().unwrap();
    let mut web = WebPort::start(&leg_b, roots, mesh.port(), 0, 0).await;
    let registry = registry();
    // The address is known before the port this time.
    preference(&registry, Some(mesh.ip())).await;
    let (supervisor, _directory) = supervise(web.device(&ca), &registry);
    assert_eq!(
        web.next("first web-port link").await,
        WebPortEvent::Admitted(0)
    );
    let _first = mesh_admitted(&mut server, "the first move").await;
    on_mesh_at(&registry, mesh).await;
    assert_eq!(
        web.next("first web-port close").await,
        WebPortEvent::Closed(0)
    );
    // Silently stop answering: no close, no reset.
    server
        .dropping
        .store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(
        web.next("the web port takes the link back from a silent mesh")
            .await,
        WebPortEvent::Admitted(1)
    );
    until(
        &registry,
        ServerLinkKind::Fallback,
        ServerLinkReason::MeshUnavailable,
    )
    .await;
    server
        .dropping
        .store(false, std::sync::atomic::Ordering::Release);
    let _second = mesh_admitted(&mut server, "the mesh is dialled again after its wait").await;
    on_mesh_at(&registry, mesh).await;
    assert_eq!(
        web.next("second web-port close").await,
        WebPortEvent::Closed(1)
    );
    supervisor.abort();
    let _ = supervisor.await;
}

/// One silence guard watches the whole mesh link. A notice that lands back on
/// the same mesh address (here the link port is announced away and back, with
/// no await between, every 40 ms) wakes the link's loop but must not restart
/// the guard's silence clock: a silent mesh still hands the link back to the
/// web port, although the guard's 200 ms never pass without such a notice.
#[tokio::test]
async fn a_renewed_notice_of_the_same_address_does_not_hide_a_silent_mesh() {
    let ca = root();
    let roots = std::slice::from_ref(&ca.certificate);
    let leg_b = leaf(&ca, true);
    let mut server = Server::new(&leg_b, roots, "127.0.0.1:0".parse().unwrap());
    let mesh = server.endpoint.local_addr().unwrap();
    let mut web = WebPort::start(&leg_b, roots, mesh.port(), 0, 0).await;
    let registry = registry();
    preference(&registry, Some(mesh.ip())).await;
    let (supervisor, _directory) = supervise(web.device(&ca), &registry);
    assert_eq!(
        web.next("first web-port link").await,
        WebPortEvent::Admitted(0)
    );
    let _moved = mesh_admitted(&mut server, "the move onto the mesh").await;
    on_mesh_at(&registry, mesh).await;
    assert_eq!(
        web.next("first web-port close").await,
        WebPortEvent::Closed(0)
    );
    let port = mesh.port();
    let same = format!(r#"{{"port":{port}}}"#);
    let mut renewals = tokio::time::interval(Duration::from_millis(40));
    // Silently stop answering: no close, no reset.
    server
        .dropping
        .store(true, std::sync::atomic::Ordering::Release);
    let fallback = tokio::time::timeout(STEP, async {
        loop {
            tokio::select! {
                event = web.events.recv() => return event,
                _ = renewals.tick() => {
                    // Away and back with no await between: the loop wakes and
                    // finds the address it is on.
                    assert!(registry.announce_link_port(br#"{"port":9}"#));
                    assert!(registry.announce_link_port(same.as_bytes()));
                }
            }
        }
    })
    .await
    .expect("a silent mesh behind renewed notices still hands the link back");
    assert_eq!(fallback, Some(WebPortEvent::Admitted(1)));
    supervisor.abort();
    let _ = supervisor.await;
}

/// The mesh proposes another server address mid-session: the device leaves the
/// old one and moves onto the new one at once, without waiting out a backoff.
#[tokio::test]
async fn a_changed_mesh_address_moves_the_link_at_once() {
    let ca = root();
    let roots = std::slice::from_ref(&ca.certificate);
    let leg_b = leaf(&ca, true);
    let mut server = Server::new(&leg_b, roots, "127.0.0.1:0".parse().unwrap());
    let first = server.endpoint.local_addr().unwrap();
    let second = server.lease("127.0.0.2");
    let mut web = WebPort::start(&leg_b, roots, first.port(), 0, 0).await;
    let registry = registry();
    preference(&registry, Some(first.ip())).await;
    let (supervisor, _directory) = supervise(web.device(&ca), &registry);
    assert_eq!(
        web.next("first web-port link").await,
        WebPortEvent::Admitted(0)
    );
    let _old = mesh_admitted(&mut server, "the first move").await;
    on_mesh_at(&registry, first).await;
    preference(&registry, Some(second.ip())).await;
    let _new = mesh_admitted(&mut server, "the device dials the new address").await;
    on_mesh_at(&registry, second).await;
    supervisor.abort();
    let _ = supervisor.await;
}

/// A mesh address that refuses every dial (here: a listener whose leg-B
/// certificate this device does not trust) is not dialled in a loop: the waits
/// between dials grow, and the web-port link carries on undisturbed.
#[tokio::test]
async fn a_refusing_mesh_is_not_dialled_in_a_loop() {
    let ca = root();
    let roots = std::slice::from_ref(&ca.certificate);
    let leg_b = leaf(&ca, true);
    let stranger = root();
    let refusing = quinn::Endpoint::server(
        remote_quic::server_config(
            &leaf(&stranger, true),
            std::slice::from_ref(&stranger.certificate),
        )
        .unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mesh = refusing.local_addr().unwrap();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = attempts.clone();
    let listener = refusing.clone();
    let accepting = tokio::spawn(async move {
        while let Some(incoming) = listener.accept().await {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = incoming.await;
            });
        }
    });
    let mut web = WebPort::start(&leg_b, roots, mesh.port(), 0, 0).await;
    let registry = registry();
    preference(&registry, Some(mesh.ip())).await;
    let (supervisor, _directory) = supervise(web.device(&ca), &registry);
    assert_eq!(web.next("web-port link").await, WebPortEvent::Admitted(0));
    tokio::time::timeout(STEP, async {
        while attempts.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            // sleep: poll until the first mesh dial arrives.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the device dials the mesh address");
    // sleep: a window in which waits of 1 s then 2 s allow at most two more dials.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let dialled = attempts.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        dialled <= 3,
        "a refusing mesh address was dialled {dialled} times in 2.5 s"
    );
    until(
        &registry,
        ServerLinkKind::Fallback,
        ServerLinkReason::MeshUnavailable,
    )
    .await;
    assert!(
        web.events.try_recv().is_err(),
        "the web-port link was never dropped for a refused mesh dial"
    );
    supervisor.abort();
    let _ = supervisor.await;
    accepting.abort();
    refusing.close(0u32.into(), b"");
}

/// Only the server's control stream may name the mesh link port: the same
/// call on a terminal stream ends the web-port link, sets no destination, and
/// the device never dials the mesh; it links over the web port again.
///
/// The stream is even on purpose. The device ends a link on any odd stream
/// before it reads the frame, so an odd stream would never reach the
/// control-stream rule this test is about.
#[tokio::test]
async fn a_link_port_on_a_terminal_stream_is_refused() {
    let ca = root();
    let roots = std::slice::from_ref(&ca.certificate);
    let leg_b = leaf(&ca, true);
    let server = Server::new(&leg_b, roots, "127.0.0.1:0".parse().unwrap());
    let mesh = server.endpoint.local_addr().unwrap();
    let mut web = WebPort::start(&leg_b, roots, mesh.port(), 0, 2).await;
    let registry = registry();
    preference(&registry, Some(mesh.ip())).await;
    let (supervisor, _directory) = supervise(web.device(&ca), &registry);
    assert_eq!(
        web.next("first web-port link").await,
        WebPortEvent::Admitted(0)
    );
    assert_eq!(
        web.next("a link port on a terminal stream ends the link")
            .await,
        WebPortEvent::Closed(0)
    );
    assert_eq!(
        web.next("the device links over the web port again").await,
        WebPortEvent::Admitted(1)
    );
    assert_eq!(*registry.server_destination().borrow(), None);
    assert_eq!(server.connections(), 0, "the mesh was never dialled");
    supervisor.abort();
    let _ = supervisor.await;
}

/// The web port gets the direct dial's head start (200 ms) only when the mesh
/// can be dialled now: with no destination, or while the mesh waits out a
/// failure, it starts at once. The bound is a literal here, so a changed head
/// start fails this test instead of moving with it.
#[tokio::test(start_paused = true)]
async fn the_web_port_waits_for_the_mesh_only_when_it_can_be_dialled() {
    use super::super::mesh_move::{MeshRetry, web_head_start};
    let destination: SocketAddr = "127.0.0.1:7443".parse().unwrap();
    let mut retry = MeshRetry::new();
    assert_eq!(web_head_start(None, &retry), Duration::ZERO);
    assert_eq!(
        web_head_start(Some(destination), &retry),
        Duration::from_millis(200)
    );
    retry.dialing(destination);
    retry.failed();
    assert_eq!(
        web_head_start(Some(destination), &retry),
        Duration::ZERO,
        "a mesh that waits out a failure does not hold the web port back"
    );
}

/// A failed mesh dial ends the web port's 200 ms head start at once (paused
/// clock: no time passes), and without one the head start runs to its end.
#[tokio::test(start_paused = true)]
async fn a_failed_mesh_dial_ends_the_web_ports_head_start() {
    use super::super::mesh_move::web_start;
    let head_start = Duration::from_millis(200);
    let failed = tokio::sync::Notify::new();
    let started = tokio::time::Instant::now();
    failed.notify_one();
    web_start(head_start, &failed).await;
    assert_eq!(started.elapsed(), Duration::ZERO);
    let quiet = tokio::sync::Notify::new();
    web_start(head_start, &quiet).await;
    assert_eq!(started.elapsed(), head_start);
}

/// The mesh waits: the first retry waits a second, each failure doubles the
/// wait up to five minutes, and a link that lasted starts the steps over.
#[tokio::test(start_paused = true)]
async fn the_mesh_retry_backs_off_and_resets_after_a_settled_link() {
    use super::super::mesh_move::MeshRetry;
    let address: SocketAddr = "127.0.0.1:7443".parse().unwrap();
    let mut retry = MeshRetry::new();
    assert!(retry.due(), "the first dial starts at once");
    retry.dialing(address);
    retry.failed();
    assert!(!retry.due());
    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(!retry.due(), "the first wait is one second");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(retry.due());
    retry.failed();
    tokio::time::advance(Duration::from_millis(1999)).await;
    assert!(!retry.due(), "the second wait doubles");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(retry.due());
    for _ in 0..20 {
        retry.failed();
    }
    tokio::time::advance(Duration::from_secs(299)).await;
    assert!(!retry.due());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(retry.due(), "the wait stops growing at five minutes");
    // A short link keeps the grown wait.
    retry.ended(Duration::from_secs(59));
    tokio::time::advance(Duration::from_secs(299)).await;
    assert!(!retry.due(), "a link that did not settle keeps backing off");
    tokio::time::advance(Duration::from_secs(1)).await;
    // A settled link starts over at one second.
    retry.ended(Duration::from_secs(60));
    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(!retry.due());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(retry.due(), "a settled link starts the waits over");
}

/// Only a new destination skips the wait: the same one, or none, keeps it.
#[tokio::test(start_paused = true)]
async fn only_a_new_destination_skips_the_mesh_wait() {
    use super::super::mesh_move::MeshRetry;
    let old: SocketAddr = "127.0.0.1:7443".parse().unwrap();
    let new: SocketAddr = "127.0.0.2:7443".parse().unwrap();
    let mut retry = MeshRetry::new();
    retry.dialing(old);
    retry.failed();
    retry.retarget(Some(old));
    assert!(!retry.due(), "the same destination waits");
    retry.retarget(None);
    assert!(!retry.due(), "a withdrawn destination waits");
    retry.retarget(Some(new));
    assert!(retry.due(), "a new destination is dialled at once");
}

/// App Windows lanes exist only on a native QUIC link. The web port never
/// offers them, even when its server says it could; after the move the
/// server's offer reaches the plugins, and leaving the mesh withdraws it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn app_window_lanes_arrive_with_the_move_onto_the_mesh() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let native = infraternal_protocol::desktop::NATIVE_CAPABILITY;
    let ca = root();
    let roots = std::slice::from_ref(&ca.certificate);
    let leg_b = leaf(&ca, true);
    let endpoint = quinn::Endpoint::server(
        remote_quic::server_config(&leg_b, roots).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mesh = endpoint.local_addr().unwrap();
    let mut web = WebPort::start(&leg_b, roots, mesh.port(), native, 0).await;
    let caps = Arc::new(AtomicU64::new(0));
    let mut plugins = PluginRegistry::default();
    plugins.register(Box::<Fixture>::default()).unwrap();
    plugins.register(Box::new(LaneProbe(caps.clone()))).unwrap();
    let registry = crate::plugin_control::Registry::new(plugins);
    let (supervisor, _directory) = supervise(web.device(&ca), &registry);
    assert_eq!(web.next("web-port link").await, WebPortEvent::Admitted(0));
    until(
        &registry,
        ServerLinkKind::Fallback,
        ServerLinkReason::MeshUnavailable,
    )
    .await;
    // sleep: give an offer the web port should not pass on time to arrive.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        caps.load(Ordering::SeqCst),
        0,
        "the web port carries no App Windows lanes"
    );
    preference(&registry, Some(mesh.ip())).await;
    let connection = tokio::time::timeout(STEP, async {
        endpoint.accept().await.unwrap().await.unwrap()
    })
    .await
    .expect("the device dials the mesh address");
    let (send, receive) = connection.accept_bi().await.unwrap();
    let control = NativeChannel::control(send, receive).unwrap();
    let mut rx = Receive::default();
    let ping = rx.next(&control).await.unwrap();
    let Frame::Ping { nonce, sent_us } = ping.frame else {
        panic!("the mesh link is proven before its Hello");
    };
    Transmit::default()
        .send(&control, 0, &Frame::Pong { nonce, sent_us })
        .await
        .unwrap();
    assert!(
        matches!(rx.next(&control).await.unwrap().frame, Frame::Hello { caps, .. } if caps & native != 0),
        "the device offers App Windows lanes on the mesh"
    );
    Transmit::default()
        .send(
            &control,
            0,
            &Frame::Hello {
                version: 1,
                caps: native | remote_quic::REMOTE_WRITER_BINDING,
                client_info: "fixture",
            },
        )
        .await
        .unwrap();
    tokio::time::timeout(STEP, async {
        while caps.load(Ordering::SeqCst) != native {
            // sleep: poll what the plugins were told.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("App Windows lanes reach the plugins after the move");
    // The mesh goes away: the lanes go with it, and the web port takes over.
    connection.close(0u32.into(), b"");
    assert_eq!(
        web.next("first web-port close").await,
        WebPortEvent::Closed(0)
    );
    assert_eq!(
        web.next("the web port takes the link back").await,
        WebPortEvent::Admitted(1)
    );
    tokio::time::timeout(STEP, async {
        while caps.load(Ordering::SeqCst) != 0 {
            // sleep: poll what the plugins were told.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("leaving the mesh withdraws App Windows lanes");
    supervisor.abort();
    let _ = supervisor.await;
    endpoint.close(0u32.into(), b"");
}

/// A plugin with one native wire stream that records the transport
/// capabilities it is told, as an App Windows provider would see them.
#[cfg(target_os = "linux")]
struct LaneProbe(Arc<std::sync::atomic::AtomicU64>);

/// [`LaneProbe`]'s descriptor: one native stream on the shared test wire.
#[cfg(target_os = "linux")]
static LANE_PROBE: PluginDescriptor = PluginDescriptor {
    id: "lanes",
    api: infraternal_plugin_api::API_VERSION,
    actions: &[],
    topics: &[],
    settings: None,
    events: &[],
    defaults: &[],
    dependencies: &[],
    can_enable_components: &[],
    roles: &[infraternal_plugin_api::RoleDef {
        id: "node",
        requires: &[],
        default_enabled: true,
    }],
    streams: &[infraternal_plugin_api::StreamDef {
        id: "lanes.native",
        schema: infraternal_plugin_api::SchemaRef("lanes.wire"),
        resumable: false,
        wire: Some(crate::remote_native_tests::PLUGIN_WIRE),
    }],
    max_frame_len: 8192,
    unavailable: b"{}",
    unavailable_event: b"{}",
};

#[cfg(target_os = "linux")]
impl AgentPlugin for LaneProbe {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &LANE_PROBE
    }
    fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::UnknownAction)
    }
    fn wire_provider(&self) -> Option<Arc<dyn infraternal_plugin_api::streams::WireProvider>> {
        Some(Arc::new(Self(self.0.clone())))
    }
    fn transport_capabilities(&mut self, caps: u64) {
        self.0.store(caps, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(target_os = "linux")]
impl infraternal_plugin_api::streams::WireProvider for LaneProbe {
    fn serve(
        &self,
        _: &'static infraternal_plugin_api::streams::WireStreamDef,
        _: bytes::Bytes,
        _: Arc<dyn infraternal_plugin_api::streams::WireLane>,
    ) -> infraternal_plugin_api::Operation<'static, Result<(), ()>> {
        Box::pin(async { Err(()) })
    }
}
