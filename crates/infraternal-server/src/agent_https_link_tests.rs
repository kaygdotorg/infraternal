//! The HTTPS agent link runs leg-B mutual TLS inside its WebSocket (#559):
//! real `/remote/agent` routes behind real HTTPS acceptors or a
//! TLS-terminating reverse proxy, real listeners whose acceptor the route
//! uses, the real infraternal agent `connect`, and relays in between that hold
//! an HTTPS certificate the agent trusts.
//!
//! Every socket here is on 127.0.0.1; nothing leaves the host.
use super::*;
use infraternal_agent::{
    remote_client::RemoteIdentity,
    remote_tls::TcpTls,
    remote_websocket::{self, WebSocketCarrier, carrier_config},
    server_leaf_floor::ServerLeafFloor,
};
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// Unix seconds now.
fn now() -> i64 {
    crate::runtime::unix_seconds().unwrap()
}

/// The `client_info` every test agent sends in its Hello. A relay that ever
/// sees it in clear text has read the link.
const MARKER: &str = "j1201-https-link-marker";

/// One server: its leg-B listeners (whose acceptor `/remote/agent` uses)
/// and an HTTPS or plain-HTTP app listener with the agent route.
struct Server {
    /// Keeps the leg-B listeners (and so the current acceptor) alive.
    listeners: RemoteListeners,
    /// The app listener's address.
    app: SocketAddr,
    /// The devices this server has linked, as `/remote/agent` admits them.
    hosts: RemoteHosts,
    /// The app listener's task.
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start a server serving leg-B `leaf`, whose app listener terminates TLS
/// with `https` (as `config.tls` does), or speaks plain HTTP when `https` is
/// `None` (behind a reverse proxy).
async fn start_server(
    leaf: &Identity,
    root: &X509,
    store: EnrollmentStore,
    https: Option<&Identity>,
) -> Server {
    start_server_at("127.0.0.1:0".parse().unwrap(), leaf, root, store, https).await
}

/// [`start_server`] with the leg-B listeners bound to `address`.
async fn start_server_at(
    address: SocketAddr,
    leaf: &Identity,
    root: &X509,
    store: EnrollmentStore,
    https: Option<&Identity>,
) -> Server {
    let hosts = RemoteHosts::default();
    let listeners = RemoteListeners::start(
        address,
        leaf,
        std::slice::from_ref(root),
        store.clone(),
        hosts.clone(),
    )
    .await
    .unwrap();
    serve_app(listeners, hosts, store, https)
}

/// Serve `/remote/agent` for `hosts` on a fresh loopback app listener,
/// terminating TLS with `https` or speaking plain HTTP when it is `None`.
fn serve_app(
    listeners: RemoteListeners,
    hosts: RemoteHosts,
    store: EnrollmentStore,
    https: Option<&Identity>,
) -> Server {
    let app = crate::remote_agent_http::router(hosts.clone(), store);
    serve_router(listeners, hosts, app, https)
}

/// [`serve_app`] with the agent routes `app` already built, so a case can
/// choose the route's limits.
fn serve_router(
    listeners: RemoteListeners,
    hosts: RemoteHosts,
    app: axum::Router,
    https: Option<&Identity>,
) -> Server {
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let task = if let Some(https) = https {
        let config = axum_server::tls_openssl::OpenSSLConfig::from_der(
            &https.certificate.to_der().unwrap(),
            &https.key.private_key_to_der().unwrap(),
        )
        .unwrap();
        tokio::spawn(async move {
            let _ = axum_server::from_tcp(listener)
                .unwrap()
                .acceptor(crate::server_tls::acceptor(config))
                .serve(app)
                .await;
        })
    } else {
        let listener = TcpListener::from_std(listener).unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        })
    };
    Server {
        listeners,
        app: address,
        hosts,
        task,
    }
}

/// A TLS acceptor presenting `certificate`, as a proxy or relay would.
fn outer_acceptor(certificate: &Identity) -> SslAcceptor {
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_certificate(&certificate.certificate).unwrap();
    acceptor.set_private_key(&certificate.key).unwrap();
    acceptor.build()
}

/// A TLS-terminating proxy at a fresh address: it presents `certificate` to
/// whoever connects and forwards the decrypted bytes to `upstream`, over a new
/// TLS session when `upstream_tls` (a relay in front of a `config.tls`
/// server) or as plain TCP (a reverse proxy in front of a plain-HTTP server).
/// Every byte it reads from the agent in clear text is recorded in the
/// returned capture, one entry per connection.
async fn proxy(
    certificate: &Identity,
    upstream: SocketAddr,
    upstream_tls: bool,
) -> (SocketAddr, Capture, tokio::task::JoinHandle<()>) {
    let acceptor = outer_acceptor(certificate);
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    // The relay does not care whom it talks to upstream.
    connector.set_verify(SslVerifyMode::NONE);
    let connector = connector.build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let capture = Capture::default();
    let captured = capture.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let connector = connector.clone();
            let capture = captured.clone();
            tokio::spawn(async move {
                let capture = capture.connection();
                let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                let mut downstream = tokio_openssl::SslStream::new(ssl, socket).unwrap();
                if std::pin::Pin::new(&mut downstream).accept().await.is_err() {
                    return;
                }
                let Ok(upstream) = TcpStream::connect(upstream).await else {
                    return;
                };
                if upstream_tls {
                    let ssl = connector
                        .configure()
                        .unwrap()
                        .into_ssl("localhost")
                        .unwrap();
                    let mut upstream = tokio_openssl::SslStream::new(ssl, upstream).unwrap();
                    if std::pin::Pin::new(&mut upstream).connect().await.is_ok() {
                        relay(downstream, upstream, capture).await;
                    }
                } else {
                    relay(downstream, upstream, capture).await;
                }
            });
        }
    });
    (address, capture, task)
}

/// The bytes one proxied connection read from the agent.
type Recorded = Arc<Mutex<Vec<u8>>>;

/// What a proxy decrypted from the agent: the bytes of each connection.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Recorded>>>);

impl Capture {
    /// Start recording a new connection.
    fn connection(&self) -> Recorded {
        let connection = Arc::default();
        self.0.lock().unwrap().push(Arc::clone(&connection));
        connection
    }

    /// The WebSocket payload each connection carried, unmasked.
    fn payloads(&self) -> Vec<Vec<u8>> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|connection| unmasked_payload(&connection.lock().unwrap()))
            .collect()
    }
}

/// The concatenated payload of the binary (and continuation) WebSocket
/// frames after the HTTP upgrade request in `capture`, with the client's
/// masks removed: what the agent put inside the WebSocket.
fn unmasked_payload(capture: &[u8]) -> Vec<u8> {
    let Some(start) = capture.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Vec::new();
    };
    let mut rest = &capture[start + 4..];
    let mut payload = Vec::new();
    while rest.len() >= 2 {
        let opcode = rest[0] & 0x0f;
        let masked = rest[1] & 0x80 != 0;
        let (length, mut at) = match rest[1] & 0x7f {
            126 if rest.len() >= 4 => (usize::from(u16::from_be_bytes([rest[2], rest[3]])), 4),
            127 if rest.len() >= 10 => (
                usize::try_from(u64::from_be_bytes(rest[2..10].try_into().unwrap())).unwrap(),
                10,
            ),
            126 | 127 => break,
            short => (usize::from(short), 2),
        };
        let mask = if masked {
            let Some(mask) = rest.get(at..at + 4) else {
                break;
            };
            at += 4;
            [mask[0], mask[1], mask[2], mask[3]]
        } else {
            [0; 4]
        };
        let Some(data) = rest.get(at..at + length) else {
            break;
        };
        if opcode == 0 || opcode == 2 {
            payload.extend(
                data.iter()
                    .enumerate()
                    .map(|(index, byte)| byte ^ mask[index % 4]),
            );
        }
        rest = &rest[at + length..];
    }
    payload
}

/// Check that every connection in `capture` carried TLS records inside its
/// WebSocket and never the agent's Hello in clear text.
fn assert_only_inner_ciphertext(capture: &Capture, who: &str) {
    let payloads = capture.payloads();
    assert!(!payloads.is_empty(), "the {who} carried no connection");
    for payload in payloads {
        // A TLS handshake record (type 22) opens the inner stream, so the
        // frame parser above really saw the agent's bytes.
        assert_eq!(payload.first(), Some(&0x16), "the {who} saw no inner TLS");
        assert!(
            !payload
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes()),
            "the {who} read the agent's Hello in clear text"
        );
    }
}

/// Copy both ways until either side ends, recording the agent's bytes.
async fn relay<D, U>(downstream: D, upstream: U, capture: Recorded)
where
    D: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut agent_read, mut agent_write) = tokio::io::split(downstream);
    let (mut server_read, mut server_write) = tokio::io::split(upstream);
    let up = async {
        let mut buffer = vec![0; 16 * 1024];
        while let Ok(read) = agent_read.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            capture.lock().unwrap().extend_from_slice(&buffer[..read]);
            if server_write.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
    };
    let down = tokio::io::copy(&mut server_read, &mut agent_write);
    tokio::select! {
        () = up => {}
        _ = down => {}
    }
}

/// A relay that holds an HTTPS certificate the agent trusts and answers
/// `/remote/agent` itself, running the inner TLS with `inner` (which is not
/// the server's CA-issued leaf; the relay has no such key). It trusts the
/// agent's CA so that only the agent's own checks can stop it.
async fn impostor(
    outer: &Identity,
    inner: &Identity,
    root: &X509,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let acceptor = outer_acceptor(outer);
    let inner = remote_tls::server_config(inner, std::slice::from_ref(root)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let inner = inner.clone();
            tokio::spawn(async move {
                let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                let mut outer = tokio_openssl::SslStream::new(ssl, socket).unwrap();
                if std::pin::Pin::new(&mut outer).accept().await.is_err() {
                    return;
                }
                let Ok(socket) =
                    tokio_tungstenite::accept_async_with_config(outer, Some(carrier_config()))
                        .await
                else {
                    return;
                };
                let _ =
                    remote_tls::accept_over(WebSocketCarrier::new(socket).into_carrier(), &inner)
                        .await;
            });
        }
    });
    (address, task)
}

/// What one infraternal agent knows: its identity and enrollment trust.
struct Agent {
    identity: Identity,
    root: X509,
    floor: ServerLeafFloor,
}

impl Agent {
    /// Run the real HTTPS link setup against `origin`, pinning `https` as the
    /// agent does for a `config.tls` server.
    async fn connect(&self, origin: SocketAddr, https: &X509) -> io::Result<TcpTls> {
        let roots = [self.root.clone()];
        remote_websocket::connect(
            &format!("https://localhost:{}", origin.port()),
            &self.identity,
            Some(https),
            false,
            &remote_websocket::ServerTrust {
                roots: &roots,
                server_name: "localhost",
                floor: &self.floor,
            },
        )
        .await
    }

    /// Connect, send Hello and wait for the server's Hello: the link is up
    /// and the host admitted.
    async fn admitted(&self, origin: SocketAddr, https: &X509) -> io::Result<()> {
        let channel = self.connect(origin, https).await?;
        greet(&channel).await
    }
}

/// Send the agent's Hello on `channel` and wait for the server's.
async fn greet(channel: &TcpTls) -> io::Result<()> {
    Transmit::default()
        .send(
            channel,
            0,
            &Frame::Hello {
                version: 1,
                caps: 0,
                client_info: MARKER,
            },
        )
        .await?;
    let mut receive = Receive::default();
    let answer = tokio::time::timeout(Duration::from_secs(5), receive.next(channel))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if matches!(answer.frame, Frame::Hello { .. }) {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// A server certificate for `localhost` from a CA of its own, as an
/// operator's HTTPS certificate (or a relay's publicly trusted one) would be.
fn https_certificate() -> Identity {
    identities().0
}

/// The fixtures every case needs: CA material, an enrolled agent, and the
/// HTTPS certificate a `config.tls` server would serve (from another CA, as
/// an operator's certificate would be).
async fn setup() -> (crate::ca::CaMaterial, Agent, EnrollmentStore, Identity) {
    let (_, node, root, material) = identities();
    let (store, _pool, _host, _) = super::revocation::admitted_store(&node, &root).await;
    let https = https_certificate();
    let agent = Agent {
        identity: node,
        root,
        floor: ServerLeafFloor::default(),
    };
    (material, agent, store, https)
}

/// The real server, terminating TLS itself: the link completes, the host is
/// admitted, and the floor records the leaf the listeners serve.
#[tokio::test]
async fn direct_https_link_runs_leg_b_and_records_the_leaf() {
    let (material, agent, store, https) = setup().await;
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
    agent
        .admitted(server.app, &https.certificate)
        .await
        .expect("the real server completes leg-B TLS inside the WebSocket");
    assert_eq!(
        agent.floor.newest(),
        Some(
            infraternal_plugin_remote::server_leaf_floor::not_before_seconds(
                &leaf.certificate.to_der().unwrap(),
            )
            .unwrap()
        )
    );
}

/// A server without `--remote-listen` (Q15, #1053): its leg-B listener binds
/// where the server binds it then, loopback only, so nothing but the web port
/// is public, and a device still links and is admitted through the web port's
/// `/remote/agent`.
#[tokio::test]
async fn without_a_remote_listener_the_web_port_link_admits_the_device() {
    let (material, agent, store, https) = setup().await;
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server_at(
        crate::remote_startup::listener_address(None),
        &leaf,
        &agent.root,
        store,
        Some(&https),
    )
    .await;
    assert!(
        server.listeners.local_addr().unwrap().ip().is_loopback(),
        "without --remote-listen the leg-B listener opens no public port"
    );
    agent
        .admitted(server.app, &https.certificate)
        .await
        .expect("the device links through the web port without a remote listener");
}

/// A device that takes server path proposals is told, on its web-port link's control
/// stream, the port the server's link listener answers on (and so on the server's mesh
/// address), so it can move its link onto the mesh (#1086).
#[cfg(feature = "mesh")]
#[tokio::test]
async fn the_web_port_link_tells_the_device_the_mesh_link_port() {
    let (material, agent, store, https) = setup().await;
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server_at(
        crate::remote_startup::listener_address(None),
        &leaf,
        &agent.root,
        store,
        Some(&https),
    )
    .await;
    let channel = agent.connect(server.app, &https.certificate).await.unwrap();
    let hello = Frame::Hello {
        version: 1,
        caps: infraternal_plugin_api::channel::SERVER_PATH_PROPOSALS,
        client_info: MARKER,
    };
    Transmit::default().send(&channel, 0, &hello).await.unwrap();
    let mut receive = Receive::default();
    let (stream, port) = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let decoded = receive.next(&channel).await.unwrap();
            if let Frame::Call {
                action_id: "transport.server.link_port",
                input_json,
                ..
            } = decoded.frame
            {
                let input: serde_json::Value = serde_json::from_slice(input_json).unwrap();
                return (decoded.stream_id, input["port"].as_u64().unwrap());
            }
        }
    })
    .await
    .expect("the server tells a web-port device its mesh link port");
    assert_eq!(stream, 0, "only the server control stream says it");
    assert_eq!(
        port,
        u64::from(server.listeners.local_addr().unwrap().port())
    );
}

/// The device's QUIC link to `address`, Hello answered: the link the server
/// admitted, with the endpoint that keeps it alive.
async fn quic_admitted(
    address: SocketAddr,
    agent: &Agent,
) -> (
    quinn::Endpoint,
    quinn::Connection,
    infraternal_agent::remote_native::NativeChannel,
) {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        remote_quic::client_config(&agent.identity, std::slice::from_ref(&agent.root)).unwrap(),
    );
    let connection = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(address, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (send, receive) = connection.open_bi().await.unwrap();
    let channel = infraternal_agent::remote_native::NativeChannel::control(send, receive).unwrap();
    let hello = Frame::Hello {
        version: 1,
        caps: remote_quic::REMOTE_WRITER_BINDING,
        client_info: MARKER,
    };
    Transmit::default().send(&channel, 0, &hello).await.unwrap();
    let mut receive = Receive::default();
    let answer = tokio::time::timeout(Duration::from_secs(5), receive.next(&channel))
        .await
        .expect("the server answers the QUIC link's Hello")
        .unwrap();
    assert!(matches!(answer.frame, Frame::Hello { version: 1, .. }));
    (endpoint, connection, channel)
}

/// The generation of device `host`'s current link: it changes when another
/// link replaces it.
async fn generation(server: &Server, host: Uuid) -> Uuid {
    server
        .hosts
        .binding(host)
        .await
        .expect("the device has a live link")
        .3
}

/// A web-port Hello that reaches the server after the device moved onto QUIC
/// (its Hello was in flight when the device left the web port) must not take
/// over from the QUIC link the device still holds. Once that QUIC link is
/// closed, the web port admits the device again (#1086).
#[tokio::test]
async fn a_late_web_port_link_never_replaces_a_quic_link_the_device_holds() {
    let (_, node, root, material) = identities();
    let (store, _pool, host, _) = super::revocation::admitted_store(&node, &root).await;
    let https = https_certificate();
    let agent = Agent {
        identity: node,
        root,
        floor: ServerLeafFloor::default(),
    };
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
    let quic = server.listeners.local_addr().unwrap();
    let (endpoint, connection, _control) = quic_admitted(quic, &agent).await;
    let on_quic = generation(&server, host).await;
    assert!(
        agent
            .admitted(server.app, &https.certificate)
            .await
            .is_err(),
        "a web-port link is refused while the device's QUIC link answers"
    );
    assert_eq!(
        generation(&server, host).await,
        on_quic,
        "the QUIC link stays current"
    );
    connection.close(0u32.into(), b"left the mesh");
    endpoint.close(0u32.into(), b"left the mesh");
    endpoint.wait_idle().await;
    agent
        .admitted(server.app, &https.certificate)
        .await
        .expect("once the device has left its QUIC link, the web port admits it");
    assert_ne!(generation(&server, host).await, on_quic);
}

/// The other order: the web-port link is current and the device moves onto
/// QUIC, which takes over. A web-port Hello that arrives after that is stale
/// and is refused (#1086).
#[tokio::test]
async fn a_quic_link_takes_over_from_the_web_port_and_keeps_the_link() {
    let (_, node, root, material) = identities();
    let (store, _pool, host, _) = super::revocation::admitted_store(&node, &root).await;
    let https = https_certificate();
    let agent = Agent {
        identity: node,
        root,
        floor: ServerLeafFloor::default(),
    };
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
    let web = agent.connect(server.app, &https.certificate).await.unwrap();
    greet(&web)
        .await
        .expect("the web port admits the device first");
    let on_web = generation(&server, host).await;
    let quic = server.listeners.local_addr().unwrap();
    let (_endpoint, _connection, _control) = quic_admitted(quic, &agent).await;
    let on_quic = generation(&server, host).await;
    assert_ne!(on_quic, on_web, "the QUIC link takes over");
    assert!(
        agent
            .admitted(server.app, &https.certificate)
            .await
            .is_err(),
        "a later web-port link is refused while the QUIC link answers"
    );
    assert_eq!(generation(&server, host).await, on_quic);
    drop(web);
}

/// The race between a late web-port link and the move onto QUIC: the web-port
/// link finds no QUIC link to keep, and while it waits for the registry the
/// device's QUIC link is admitted. The web-port link must not push that QUIC
/// link aside: the check that found nothing is bound to what it saw (#1086).
#[tokio::test]
async fn a_quic_link_admitted_while_a_web_port_link_waits_is_kept() {
    let (_, node, root, material) = identities();
    let (store, _pool, host, _) = super::revocation::admitted_store(&node, &root).await;
    let https = https_certificate();
    let agent = Agent {
        identity: node,
        root,
        floor: ServerLeafFloor::default(),
    };
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
    let quic = server.listeners.local_addr().unwrap();
    let (mut reached, resume) = crate::remote_runtime::admission_gap::arm(host);
    let web = agent.admitted(server.app, &https.certificate);
    tokio::pin!(web);
    tokio::select! {
        biased;
        gap = &mut reached => gap.expect("the web-port admission reaches the gap"),
        linked = &mut web => panic!("the web-port link ended before the gap: {linked:?}"),
    }
    let (_endpoint, _connection, _control) = quic_admitted(quic, &agent).await;
    let on_quic = generation(&server, host).await;
    resume.send(()).unwrap();
    assert!(
        web.await.is_err(),
        "a web-port link that waited out a QUIC admission is refused"
    );
    assert_eq!(
        generation(&server, host).await,
        on_quic,
        "the QUIC link admitted in the gap stays current"
    );
}

/// A device that leaves its QUIC link sends a close, which is new traffic
/// from it too. That close never counts as the link answering, so it cannot
/// make the server refuse the device's next web-port link (#1086).
#[tokio::test]
async fn a_closed_quic_link_never_counts_as_answering() {
    let (_, node, root, material) = identities();
    let (store, _pool, host, _) = super::revocation::admitted_store(&node, &root).await;
    let https = https_certificate();
    let agent = Agent {
        identity: node,
        root,
        floor: ServerLeafFloor::default(),
    };
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
    let quic = server.listeners.local_addr().unwrap();
    let (_endpoint, connection, _control) = quic_admitted(quic, &agent).await;
    let held = server.hosts.0.lock().await[&host]
        .native
        .clone()
        .expect("the host holds the QUIC link it was admitted on");
    let mut freshness = remote_quic::PeerFreshness::new(&held);
    connection.close(0u32.into(), b"left the mesh");
    tokio::time::timeout(Duration::from_secs(5), held.closed())
        .await
        .expect("the server sees the device close its QUIC link");
    assert!(
        !crate::remote_runtime::answered_since(&mut freshness, &held),
        "the device's close counted as its QUIC link answering"
    );
}

/// A server as production starts it with no `--remote-listen` (Q15): its
/// loopback listeners run the expired-certificate recovery service
/// (`start_with_recovery`), with a CA that can sign, and a healthy clock.
struct Recovering {
    /// The CA every leaf here comes from.
    material: crate::ca::CaMaterial,
    /// The deployment root devices trust.
    root: X509,
    /// The enrollment ledger, kept across server restarts.
    store: EnrollmentStore,
    /// The ledger's database, for cases that edit a row directly.
    pool: sqlx::SqlitePool,
    /// The enrolled device's id.
    host: Uuid,
    /// The device's leaf with its key: expired a minute ago, unless a case
    /// chose a later end with [`Recovering::start_locked`].
    expired: Identity,
    /// The certificate the app listener serves.
    https: Identity,
    /// The recovery signer, as the server's code sees it.
    source: Arc<dyn crate::ca::CaKeySource>,
    /// The same signer, which a case may unlock late.
    signer: Arc<crate::ca_memory::MemoryCaSource>,
    /// The server's clock health, already healthy.
    clock: Arc<crate::clock_health::ClockHealth>,
}

impl Recovering {
    /// Enroll one device whose leaf has just expired, with the CA unlocked.
    async fn start() -> Self {
        let recovering = Self::start_locked(now() - 60).await;
        recovering.unlock();
        recovering
    }

    /// Enroll one device whose leaf expires at Unix second `not_after`, with
    /// the CA still locked: the server can then neither renew the leaf live
    /// nor answer recovery until [`Recovering::unlock`].
    async fn start_locked(not_after: i64) -> Self {
        Self::start_locked_at(|| not_after).await
    }

    /// [`Recovering::start_locked`] with the leaf's end computed only once the
    /// fixture is ready (the server clock is healthy), so a short lifetime
    /// is not eaten by a slow setup on a loaded test host.
    async fn start_locked_at(not_after: impl FnOnce() -> i64) -> Self {
        let (_, _, root, material) = identities();
        let signer = Arc::new(crate::ca_memory::MemoryCaSource::cold_start_with_https(
            root.clone(),
            root.clone(),
        ));
        let (store, pool, host) = crate::enrollment::authority::tests::enrolled().await;
        let clock = Arc::new(crate::clock_health::ClockHealth::default());
        clock.start_monitor();
        wait_for_healthy_clock(&clock).await;
        // `expired_identity` ends the leaf 60 s before the time it is given.
        let (expired, _) = expired_identity(&pool, host, material.clone(), not_after() + 60).await;
        Self {
            material,
            root,
            store,
            pool,
            host,
            expired,
            https: https_certificate(),
            source: signer.clone(),
            signer,
            clock,
        }
    }

    /// Unlock the CA, so the server can sign recovered leaves.
    fn unlock(&self) {
        self.signer
            .unlock_from(&RecoveryUnlock(self.material.clone()))
            .unwrap();
    }

    /// Start the server serving leg-B `leaf`, listeners on loopback as with no
    /// `--remote-listen`, and the web port's `/remote/agent` over HTTPS.
    async fn serve(&self, leaf: &Identity) -> Server {
        let (listeners, hosts) = self.listeners(leaf).await;
        serve_app(listeners, hosts, self.store.clone(), Some(&self.https))
    }

    /// [`Recovering::serve`] with the web port's route under `limits`,
    /// writing its refusal lines to `refusals`.
    async fn serve_limited(
        &self,
        leaf: &Identity,
        limits: &crate::remote_agent_http::TestLimits,
        refusals: Arc<crate::remote_link_refusals::LinkRefusals>,
    ) -> Server {
        let (listeners, hosts) = self.listeners(leaf).await;
        let app = crate::remote_agent_http::router_with_limits(
            hosts.clone(),
            self.store.clone(),
            limits,
            refusals,
        );
        serve_router(listeners, hosts, app, Some(&self.https))
    }

    /// Start the loopback listeners serving leg-B `leaf` with recovery, and
    /// the registry `/remote/agent` admits into.
    async fn listeners(&self, leaf: &Identity) -> (RemoteListeners, RemoteHosts) {
        let hosts = RemoteHosts::from_source(Some(self.source.clone()));
        let listeners = RemoteListeners::start_with_recovery(
            crate::remote_startup::listener_address(None),
            leaf,
            std::slice::from_ref(&self.root),
            self.store.clone(),
            hosts.clone(),
            self.source.clone(),
            self.clock.clone(),
            None,
        )
        .await
        .unwrap();
        assert!(listeners.local_addr().unwrap().ip().is_loopback());
        (listeners, hosts)
    }

    /// The device's enrollment as the infraternal agent holds it: no direct
    /// endpoint (the server has no `--remote-listen`), only the public origin.
    fn device(&self, app: SocketAddr, floor: Arc<ServerLeafFloor>) -> RemoteIdentity {
        RemoteIdentity {
            host_id: self.host,
            identity: copy(&self.expired),
            roots: vec![self.root.clone()],
            endpoint: None,
            server_name: "localhost".into(),
            public_origin: Some(format!("https://localhost:{}", app.port())),
            https_root: Some(self.https.certificate.clone()),
            https_system_roots: false,
            execution_uid: 1002,
            server_leaf: floor,
        }
    }

    /// Recover the device's certificate the way its infraternal agent does,
    /// and return the identity it then links with.
    async fn recover(&self, device: &RemoteIdentity) -> Identity {
        let renewal = infraternal_agent::remote_renewal::RenewalIdentity::new(
            &self.expired,
            std::slice::from_ref(&self.root),
            Arc::new(RecoveryPublisher::default()),
        )
        .with_server_leaf(device.server_leaf.clone());
        infraternal_agent::remote_client::recover_certificate(device, &renewal)
            .await
            .expect("an expired device with no direct endpoint recovers through the web port");
        let recovered = renewal.current().unwrap();
        assert!(recovered.key.public_eq(&self.expired.key));
        assert!(recovered.certificate.not_after() > self.expired.certificate.not_after());
        recovered
    }

    /// Run the real infraternal agent client for the device against `server`:
    /// its whole link loop, with no direct endpoint, as the device's own
    /// operating-system user.
    fn client(&self, server: &Server) -> Client {
        let mut device = self.device(server.app, Arc::default());
        device.execution_uid = nix::unistd::Uid::effective().as_raw();
        let state = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT")
            .map_or_else(std::env::temp_dir, std::path::PathBuf::from)
            .join(format!("{:08x}", rand::random::<u32>()));
        let state = infraternal_agent::sessions::state(Some(state)).unwrap();
        let folder = state.clone();
        let published = Arc::new(RecoveryPublisher::default());
        let client_publisher: Arc<dyn infraternal_agent::remote_renewal::CertificatePublisher> =
            published.clone();
        let task = tokio::spawn(async move {
            infraternal_agent::remote_client::run_with_publisher(
                &device,
                Some(state),
                client_publisher,
            )
            .await
        });
        Client {
            task,
            published,
            folder,
        }
    }

    /// The agent that links with `identity`. Its floor starts empty: the
    /// cases check the enrollment's floor themselves.
    fn agent(&self, identity: Identity) -> Agent {
        Agent {
            identity,
            root: self.root.clone(),
            floor: ServerLeafFloor::default(),
        }
    }
}

/// The real infraternal agent client of one [`Recovering`] device, stopped and
/// its state folder removed when dropped.
struct Client {
    /// The running link loop.
    task: tokio::task::JoinHandle<io::Result<()>>,
    /// What the client published as its new leaf.
    published: Arc<RecoveryPublisher>,
    /// The client's state folder.
    folder: std::path::PathBuf,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl Client {
    /// The leaf the client last published, if it published one.
    fn published(&self) -> Option<X509> {
        self.published.0.lock().unwrap().clone()
    }
}

/// Signed recovery requests (challenges and proofs) `server`'s recovery
/// service has counted for `host` in its current one-minute window.
fn signed_attempts(server: &Server, host: Uuid) -> u16 {
    server
        .hosts
        .current_acceptor_with_recovery()
        .unwrap()
        .and_then(|(_, recovery)| recovery)
        .expect("the listeners run recovery")
        .signed_attempts(host)
}

/// The same leaf and key, as a second value.
fn copy(identity: &Identity) -> Identity {
    Identity {
        certificate: identity.certificate.clone(),
        key: identity.key.clone(),
    }
}

/// A device whose leaf expired while it was offline, enrolled with a server
/// that has no `--remote-listen`, so its enrollment names no direct endpoint
/// (D237 Q17e, Q15, #1053). Its expired leaf gets no link; it recovers through
/// the web port's `/remote/agent`, and the recovered leaf links there.
#[tokio::test]
async fn an_expired_device_without_a_direct_listener_recovers_through_the_web_port() {
    let recovering = Recovering::start().await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let device = recovering.device(server.app, Arc::default());
    assert!(device.endpoint.is_none());
    let https = &recovering.https.certificate;
    assert!(
        recovering
            .agent(copy(&recovering.expired))
            .admitted(server.app, https)
            .await
            .is_err(),
        "an expired leaf gets no link"
    );
    let recovered = recovering.recover(&device).await;
    recovering
        .agent(recovered)
        .admitted(server.app, https)
        .await
        .expect("the recovered device links through the web port");
}

/// The server's own device after a long outage: the server was down for
/// weeks, its leg-B leaf rotated, and the device's leaf expired meanwhile.
/// The device last accepted the old server leaf, recovers through the web
/// port of the restarted server (its floor moves to the new leaf), and links.
#[tokio::test]
async fn the_servers_own_device_recovers_through_the_web_port_after_a_long_outage() {
    let recovering = Recovering::start().await;
    let before =
        crate::server_leaf::issue(&recovering.material, "localhost", None, now() - 20 * 86_400)
            .unwrap();
    let floor = Arc::new(ServerLeafFloor::default());
    floor.admit(&before.certificate.to_der().unwrap()).unwrap();
    let after = crate::server_leaf::issue(
        &recovering.material,
        "localhost",
        Some(&before.certificate),
        now(),
    )
    .unwrap();
    let server = recovering.serve(&after).await;
    let device = recovering.device(server.app, floor.clone());
    let recovered = recovering.recover(&device).await;
    let after_der = after.certificate.to_der().unwrap();
    assert_eq!(
        floor.newest(),
        Some(infraternal_plugin_remote::server_leaf_floor::not_before_seconds(&after_der).unwrap()),
        "recovery checked and recorded the restarted server's leaf"
    );
    recovering
        .agent(recovered)
        .admitted(server.app, &recovering.https.certificate)
        .await
        .expect("the server's own device links again after the outage");
}

/// Wait up to `within` until `/remote/agent` reports device `host` linked
/// (`online`) or not.
async fn until_online(hosts: &RemoteHosts, host: Uuid, online: bool, within: Duration, what: &str) {
    tokio::time::timeout(within, async {
        while hosts.online(host).await != online {
            // sleep: poll the server's real link state while the infraternal agent works.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// A laptop asleep past its leaf's expiry, with only the web port to reach
/// (Q15, #1053): the real infraternal agent link loop links over
/// `/remote/agent`, the leaf expires by the device's clock and the server
/// ends the link, and the loop's next HTTPS attempt recovers the certificate
/// through the same web port and links again, with no direct endpoint.
///
/// The CA stays locked while the device is linked, so the server cannot renew
/// the leaf live; that stands in for a device that was asleep when renewal was
/// due. It is unlocked once the link has ended, so only recovery can help.
#[tokio::test]
async fn the_running_web_port_link_recovers_a_leaf_that_expired_and_links_again() {
    /// How long the device's first leaf lives: long enough to link once.
    const LIFETIME: i64 = 20;
    let recovering = Recovering::start_locked_at(|| now() + LIFETIME).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let client = recovering.client(&server);
    let host = recovering.host;
    until_online(
        &server.hosts,
        host,
        true,
        Duration::from_secs(20),
        "the device links over /remote/agent",
    )
    .await;
    until_online(
        &server.hosts,
        host,
        false,
        Duration::from_secs(u64::try_from(LIFETIME).unwrap() + 20),
        "the server ends the link once the leaf expires",
    )
    .await;
    assert!(
        client.published().is_none(),
        "nothing renewed the leaf while the CA was locked"
    );
    recovering.unlock();
    until_online(
        &server.hosts,
        host,
        true,
        Duration::from_secs(30),
        "the running link loop recovers through the web port and links again",
    )
    .await;
    assert!(!client.task.is_finished(), "the link loop keeps running");
    let recovered = client.published().expect("recovery published the new leaf");
    assert!(recovered.not_after() > recovering.expired.certificate.not_after());
}

/// A device whose leaf expired while it was off (by its own clock) recovers
/// once before its first web-port link (#1053): exactly one recovery exchange,
/// a challenge and its proof, reaches the server, and the device then links
/// with the recovered leaf (the expired one is refused at the handshake).
#[tokio::test]
async fn the_link_loop_recovers_once_before_its_first_link() {
    let recovering = Recovering::start().await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let client = recovering.client(&server);
    until_online(
        &server.hosts,
        recovering.host,
        true,
        Duration::from_secs(30),
        "the device recovers and links over /remote/agent",
    )
    .await;
    assert_eq!(
        signed_attempts(&server, recovering.host),
        2,
        "one recovery exchange: a challenge and its proof"
    );
    let recovered = client.published().expect("recovery published the new leaf");
    assert!(recovered.not_after() > recovering.expired.certificate.not_after());
}

/// A device with no direct endpoint leaves recovery to its web-port link loop
/// (#1053): the infraternal agent's startup check does not recover first, so
/// an expired leaf costs one recovery exchange before the first dial, not two
/// back to back. The CA stays locked, so every recovery is denied and the
/// expired leaf is then refused at the handshake; when that first refusal is
/// logged, exactly one recovery request has reached the server. The loop's
/// next one waits for its 200 ms backoff.
#[tokio::test]
async fn the_startup_check_leaves_recovery_to_the_link_loop() {
    let recovering = Recovering::start_locked(now() - 60).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let refusals = Arc::<crate::remote_link_refusals::LinkRefusals>::default();
    let server = recovering
        .serve_limited(&leaf, &production_limits(), refusals.clone())
        .await;
    let _client = recovering.client(&server);
    tokio::time::timeout(Duration::from_secs(20), async {
        while refusals.1.lock().unwrap().is_empty() {
            // sleep: poll the route's refusal log while the infraternal agent dials.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the expired leaf's first link is refused");
    assert_eq!(
        signed_attempts(&server, recovering.host),
        1,
        "one recovery request before the first dial"
    );
}

/// The web port's own limits, as `router` sets them, for a case that only
/// needs to read the refusal log.
fn production_limits() -> crate::remote_agent_http::TestLimits {
    crate::remote_agent_http::TestLimits {
        link: 64,
        link_per_source: 4,
        recovery: crate::remote_agent_http::RECOVERY_SLOTS,
        recovery_per_source: 1,
        first_frame: crate::remote_agent_http::RECOVERY_FIRST_FRAME,
    }
}

/// A leaf this device's clock calls current, with more than a day left,
/// never makes the link loop recover: no recovery request reaches the server
/// while the device links. The CA stays locked so live renewal cannot run.
#[tokio::test]
async fn a_leaf_current_by_the_device_clock_causes_no_recovery() {
    let recovering = Recovering::start_locked(now() + 3 * 86_400).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let client = recovering.client(&server);
    until_online(
        &server.hosts,
        recovering.host,
        true,
        Duration::from_secs(20),
        "the device links over /remote/agent",
    )
    .await;
    // sleep: give a wrongly triggered recovery time to reach the server.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(signed_attempts(&server, recovering.host), 0);
    assert!(client.published().is_none());
}

/// A retired device whose leaf expired asks to recover, the server answers
/// that it was removed, and the link loop ends with the retirement error
/// instead of dialling on (#1053).
#[tokio::test]
async fn a_retirement_answer_ends_the_link_loop() {
    let recovering = Recovering::start().await;
    recovering
        .store
        .revoke("owner", recovering.host, now())
        .await
        .unwrap();
    crate::enrollment::authority::tests::finish_fixture_cleanup(&recovering.pool, recovering.host)
        .await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let mut client = recovering.client(&server);
    let ended = tokio::time::timeout(Duration::from_secs(20), &mut client.task)
        .await
        .expect("the link loop ends after a retirement answer")
        .unwrap();
    let error = ended.expect_err("retirement ends the loop with an error");
    assert!(
        infraternal_link::supervisor::is_retired(&error),
        "the loop ends with the retirement error, not {error:?}"
    );
}

/// Waits, under one generous deadline, until the server has counted the first
/// signed recovery request for `host`. Tests that measure pacing or "only
/// once" start their window here, so a slow runner that delays the loop's
/// first request (outer HTTPS, WebSocket and inner TLS setup, the clock
/// monitor's samples) cannot make the window count zero.
async fn wait_for_first_recovery_request(server: &Server, host: Uuid) {
    tokio::time::timeout(Duration::from_secs(60), async {
        while signed_attempts(server, host) == 0 {
            // sleep: poll the server's recovery counter while the loop dials.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the link loop's first recovery request reaches the server");
}

/// A device whose expired leaf cannot recover yet (the CA is locked, so every
/// recovery is denied) keeps its link loop running and keeps asking, paced
/// by the loop's backoff (200 ms, doubling): a handful of requests in a few
/// seconds, never a spin.
#[tokio::test]
async fn a_denied_recovery_keeps_the_loop_running_at_backoff_pace() {
    let recovering = Recovering::start_locked(now() - 60).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let client = recovering.client(&server);
    wait_for_first_recovery_request(&server, recovering.host).await;
    // sleep: the pacing window starts at the loop's first counted request.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let attempts = signed_attempts(&server, recovering.host);
    assert!(
        (2..=8).contains(&attempts),
        "{attempts} denied recovery requests in the 6 s after the first"
    );
    assert!(!client.task.is_finished(), "the link loop keeps running");
    assert!(!server.hosts.online(recovering.host).await);
}

/// A device whose clock runs behind the server's: the server refuses a leaf
/// the device still calls current, with less than a day left (#1053). On the
/// web port that refusal is only a failed link, so the loop recovers once for
/// that leaf, and only once however often the link fails again.
///
/// The server cannot be given its own clock here, so the refusal comes from
/// the ledger instead: the row says the leaf is not valid yet. The server then
/// denies the recovery too (the leaf has not expired), which is what makes the
/// "only once" visible.
#[tokio::test]
async fn a_refused_leaf_in_its_last_day_recovers_once() {
    let recovering = Recovering::start_locked(now() + 3600).await;
    // The schema requires exactly seven days between the bounds, so both move
    // together, from one snapshot of the clock.
    let not_before = now() + 86_400;
    sqlx::query("UPDATE remote_certificates SET not_before=?, not_after=? WHERE host_id=?")
        .bind(not_before)
        .bind(not_before + 604_800)
        .bind(recovering.host.as_bytes().as_slice())
        .execute(&recovering.pool)
        .await
        .unwrap();
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let client = recovering.client(&server);
    wait_for_first_recovery_request(&server, recovering.host).await;
    // sleep: the "only once" window starts at the first counted request, so
    // the link fails and retries several times inside it.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        signed_attempts(&server, recovering.host),
        1,
        "one recovery request for the refused leaf"
    );
    assert!(!client.task.is_finished(), "the link loop keeps running");
    assert!(!server.hosts.online(recovering.host).await);
}

/// The case J1163 could not close: the server sits behind a TLS-terminating
/// reverse proxy, and a relay in front holds an HTTPS certificate the agent
/// trusts for the name (here: the very certificate the proxy serves).
///
/// - A relay that answers the link itself cannot: whatever key it runs the
///   inner TLS with (its HTTPS key, or a leaf for the name from another CA),
///   the agent refuses it, and its floor does not move.
/// - A relay that forwards completes the link, but only as transport: the
///   bytes it decrypted from the outer TLS never contain the agent's Hello.
#[tokio::test]
async fn relay_behind_a_reverse_proxy_cannot_complete_or_read_the_link() {
    let (material, agent, store, https) = setup().await;
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, None).await;
    let (front, front_capture, front_task) = proxy(&https, server.app, false).await;
    agent
        .admitted(front, &https.certificate)
        .await
        .expect("the reverse proxy carries the link");
    let floor = agent.floor.newest();

    let (_, _, _, stranger) = identities();
    let stranger_leaf = crate::server_leaf::issue(&stranger, "localhost", None, now()).unwrap();
    for inner in [&https, &stranger_leaf] {
        let (relay, task) = impostor(&https, inner, &agent.root).await;
        let refused = agent
            .connect(relay, &https.certificate)
            .await
            .err()
            .expect("a relay answering the inner TLS must be refused");
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        task.abort();
    }
    assert_eq!(agent.floor.newest(), floor);

    let (relay, capture, task) = proxy(&https, front, true).await;
    agent
        .admitted(relay, &https.certificate)
        .await
        .expect("a forwarding relay only carries bytes");
    assert_only_inner_ciphertext(&capture, "relay");
    // The proxy that terminates the outer TLS sees only inner ciphertext too.
    assert_only_inner_ciphertext(&front_capture, "reverse proxy");
    task.abort();
    front_task.abort();
}

/// An impostor holding a copied state directory: its HTTPS certificate is
/// accepted, and its leg-B leaf is CA-signed and unexpired. An agent with no
/// history accepts it (the same residual as on the direct dials), but once
/// it has seen the server's newer leaf it refuses the copy. A leaf from
/// another CA is never accepted.
#[tokio::test]
async fn copied_older_leaf_is_refused_on_the_https_link_too() {
    let (material, agent, store, https) = setup().await;
    let old = crate::server_leaf::issue(&material, "localhost", None, now() - 3 * 86_400).unwrap();
    let new =
        crate::server_leaf::issue(&material, "localhost", Some(&old.certificate), now()).unwrap();
    let impostor = start_server(&old, &agent.root, store.clone(), Some(&https)).await;
    agent
        .admitted(impostor.app, &https.certificate)
        .await
        .expect("chain and name checks alone accept the copied leaf");
    let real = start_server(&new, &agent.root, store.clone(), Some(&https)).await;
    agent.admitted(real.app, &https.certificate).await.unwrap();
    let refused = agent
        .connect(impostor.app, &https.certificate)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidData);

    let (_, _, _, stranger) = identities();
    let foreign = crate::server_leaf::issue(&stranger, "localhost", None, now()).unwrap();
    let foreign = start_server(&foreign, &agent.root, store, Some(&https)).await;
    let refused = agent
        .connect(foreign.app, &https.certificate)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
}

/// A rotation reaches the HTTPS link at once: the next handshake serves the
/// new leaf and raises the floor; a server still serving the replaced leaf
/// is refused from then on, while the old leaf kept working until then.
#[tokio::test]
async fn rotation_reaches_the_https_link_and_retires_the_old_leaf() {
    let (material, agent, store, https) = setup().await;
    let first =
        crate::server_leaf::issue(&material, "localhost", None, now() - 3 * 86_400).unwrap();
    let second =
        crate::server_leaf::issue(&material, "localhost", Some(&first.certificate), now()).unwrap();
    let server = start_server(&first, &agent.root, store.clone(), Some(&https)).await;
    let behind = start_server(&first, &agent.root, store, Some(&https)).await;
    agent
        .admitted(server.app, &https.certificate)
        .await
        .unwrap();
    agent
        .admitted(behind.app, &https.certificate)
        .await
        .expect("the current leaf is accepted again until it is replaced");
    server.listeners.install_server_leaf(&second).unwrap();
    agent
        .admitted(server.app, &https.certificate)
        .await
        .unwrap();
    assert_eq!(
        agent.floor.newest(),
        Some(
            infraternal_plugin_remote::server_leaf_floor::not_before_seconds(
                &second.certificate.to_der().unwrap(),
            )
            .unwrap()
        )
    );
    assert!(agent.connect(behind.app, &https.certificate).await.is_err());
}

/// A host whose certificate the ledger does not hold gets no link, whether
/// the certificate comes from the server's CA (not enrolled) or from another
/// CA (refused by the inner TLS itself).
#[tokio::test]
async fn unenrolled_host_gets_no_link() {
    let (material, agent, store, https) = setup().await;
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
    // Same CA, never enrolled in this store.
    let (_, unenrolled, _, _) = identities();
    let (_, foreign, _, _) = identities();
    for identity in [unenrolled, foreign] {
        let stranger = Agent {
            identity,
            root: agent.root.clone(),
            floor: ServerLeafFloor::default(),
        };
        assert!(
            stranger
                .admitted(server.app, &https.certificate)
                .await
                .is_err(),
            "an unenrolled host was admitted"
        );
    }
    agent
        .admitted(server.app, &https.certificate)
        .await
        .expect("the enrolled host still gets its link");
}

/// Preflight reaches the leg-B listener inside the WebSocket without any
/// identity, and reports a route that does not answer it.
#[tokio::test]
async fn preflight_reaches_leg_b_tls_and_reports_a_route_without_it() {
    let (material, agent, store, https) = setup().await;
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
    remote_websocket::preflight(
        &format!("https://localhost:{}", server.app.port()),
        Some(&https.certificate),
        false,
    )
    .await
    .expect("preflight completes against the real route");

    // A WebSocket route that talks but is not a leg-B listener.
    let acceptor = outer_acceptor(&https);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
            let mut outer = tokio_openssl::SslStream::new(ssl, socket).unwrap();
            if std::pin::Pin::new(&mut outer).accept().await.is_err() {
                continue;
            }
            if let Ok(mut socket) = tokio_tungstenite::accept_async(outer).await {
                use futures_util::SinkExt;
                let _ = socket
                    .send(tokio_tungstenite::tungstenite::Message::Binary(
                        b"not tls".to_vec().into(),
                    ))
                    .await;
                let _ = socket.close(None).await;
            }
        }
    });
    assert_eq!(
        remote_websocket::preflight(
            &format!("https://localhost:{}", address.port()),
            Some(&https.certificate),
            false,
        )
        .await,
        Err(remote_websocket::PreflightFailure::Link)
    );
    task.abort();
}

/// Cost of the HTTPS link, run by hand on the perf VM (`--ignored`):
/// link setup through the real route, and the data path with and without the
/// inner TLS layer over the same outer HTTPS WebSocket.
// Printed rates and averages only: counts stay far below 2^52.
#[allow(clippy::cast_precision_loss)]
mod bench {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

    /// CPU time this process has used so far, in microseconds.
    fn cpu_us() -> u128 {
        let time = nix::time::clock_gettime(nix::time::ClockId::CLOCK_PROCESS_CPUTIME_ID).unwrap();
        Duration::from(time).as_micros()
    }

    /// The median and the 90th percentile of `samples`, in microseconds.
    fn percentiles(samples: &mut [u128]) -> (u128, u128) {
        samples.sort_unstable();
        (samples[samples.len() / 2], samples[samples.len() * 9 / 10])
    }

    /// A TCP proxy that holds every chunk for `delay` in each direction, in
    /// order, so a round trip costs `2 * delay`.
    async fn delayed(upstream: SocketAddr, delay: Duration) -> SocketAddr {
        /// Forward `from` to `to`, releasing each chunk `delay` after it arrived.
        async fn pipe(
            mut from: tokio::net::tcp::OwnedReadHalf,
            mut to: tokio::net::tcp::OwnedWriteHalf,
            delay: Duration,
        ) {
            let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
            let reader = async move {
                let mut buffer = vec![0; 64 * 1024];
                while let Ok(read) = from.read(&mut buffer).await {
                    if read == 0
                        || sender
                            .send((tokio::time::Instant::now() + delay, buffer[..read].to_vec()))
                            .is_err()
                    {
                        break;
                    }
                }
            };
            let writer = async move {
                while let Some((due, chunk)) = receiver.recv().await {
                    tokio::time::sleep_until(due).await;
                    if to.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(reader, writer);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                socket.set_nodelay(true).unwrap();
                server.set_nodelay(true).unwrap();
                let (client_read, client_write) = socket.into_split();
                let (server_read, server_write) = server.into_split();
                tokio::spawn(pipe(client_read, server_write, delay));
                tokio::spawn(pipe(server_read, client_write, delay));
            }
        });
        address
    }

    /// Link setup through the real route on a `config.tls` server: outer
    /// TLS, upgrade, inner leg-B TLS, ledger admission and the Hello exchange.
    /// Prints wall time and process CPU (both ends) per link, then the setup
    /// time over a proxy adding 25 ms each way (50 ms per round trip).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "bench: run on the perf VM"]
    async fn bench_https_link_setup() {
        let (material, agent, store, https) = setup().await;
        let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
        let server = start_server(&leaf, &agent.root, store, Some(&https)).await;
        for _ in 0..20 {
            agent
                .admitted(server.app, &https.certificate)
                .await
                .unwrap();
        }
        let links = 300;
        let mut wall = Vec::with_capacity(links);
        let cpu = cpu_us();
        for _ in 0..links {
            let started = std::time::Instant::now();
            agent
                .admitted(server.app, &https.certificate)
                .await
                .unwrap();
            wall.push(started.elapsed().as_micros());
        }
        let cpu = (cpu_us() - cpu) / links as u128;
        let (median, p90) = percentiles(&mut wall);
        println!(
            "BENCH setup links={links} wall_median_us={median} wall_p90_us={p90} cpu_per_link_us={cpu}"
        );

        let slow = delayed(server.app, Duration::from_millis(25)).await;
        let mut wall = Vec::new();
        for _ in 0..9 {
            let started = std::time::Instant::now();
            agent.admitted(slow, &https.certificate).await.unwrap();
            wall.push(started.elapsed().as_micros());
        }
        let (median, _) = percentiles(&mut wall);
        println!(
            "BENCH setup_rtt50 links=9 wall_median_us={median} round_trips={:.2}",
            median as f64 / 50_000.0
        );
    }

    /// The outer HTTPS session and WebSocket both ends of the link share,
    /// over loopback: (agent side, server side).
    async fn outer_pair(
        https: &Identity,
        config: tokio_tungstenite::tungstenite::protocol::WebSocketConfig,
    ) -> (
        WebSocketStream<tokio_openssl::SslStream<TcpStream>>,
        WebSocketStream<tokio_openssl::SslStream<TcpStream>>,
    ) {
        let acceptor = outer_acceptor(https);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
            let mut tls = tokio_openssl::SslStream::new(ssl, socket).unwrap();
            std::pin::Pin::new(&mut tls).accept().await.unwrap();
            tokio_tungstenite::accept_async_with_config(tls, Some(config))
                .await
                .unwrap()
        });
        let socket = TcpStream::connect(address).await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        let ssl = connector
            .build()
            .configure()
            .unwrap()
            .into_ssl("localhost")
            .unwrap();
        let mut tls = tokio_openssl::SslStream::new(ssl, socket).unwrap();
        std::pin::Pin::new(&mut tls).connect().await.unwrap();
        let (client, _) = tokio_tungstenite::client_async_with_config(
            "ws://localhost/remote/agent",
            tls,
            Some(config),
        )
        .await
        .unwrap();
        (client, server.await.unwrap())
    }

    /// One end of a link's data path, as each version carries frames.
    enum Path {
        /// Before #559's inner TLS: each frame is one WebSocket binary message.
        Plain(
            Box<tokio::sync::Mutex<WebSocketStream<tokio_openssl::SslStream<TcpStream>>>>,
            tokio::sync::Mutex<Vec<u8>>,
        ),
        /// Now: leg-B TLS inside the WebSocket carrier.
        Inner(TcpTls),
    }

    impl Path {
        /// Write one frame.
        async fn write(&self, frame: &[u8]) {
            match self {
                Self::Plain(socket, _) => socket
                    .lock()
                    .await
                    .send(Message::Binary(bytes::Bytes::copy_from_slice(frame)))
                    .await
                    .unwrap(),
                Self::Inner(channel) => channel.write(frame).await.unwrap(),
            }
        }

        /// Read exactly `into.len()` bytes.
        async fn read_exact(&self, into: &mut [u8]) {
            let mut filled = 0;
            while filled < into.len() {
                match self {
                    Self::Plain(socket, pending) => {
                        let mut pending = pending.lock().await;
                        if pending.is_empty() {
                            let Some(Ok(Message::Binary(data))) = socket.lock().await.next().await
                            else {
                                panic!("the plain path ended");
                            };
                            pending.extend_from_slice(&data);
                        }
                        let count = (into.len() - filled).min(pending.len());
                        into[filled..filled + count].copy_from_slice(&pending[..count]);
                        pending.drain(..count);
                        filled += count;
                    }
                    Self::Inner(channel) => {
                        let read = channel.read(&mut into[filled..]).await.unwrap();
                        assert!(read > 0, "the inner path ended");
                        filled += read;
                    }
                }
            }
        }
    }

    /// Both ends of one data path: (agent side, server side).
    async fn paths(inner: bool) -> (Path, Path) {
        let (material, agent, _store, https) = setup().await;
        if !inner {
            let mut config = carrier_config();
            config.max_message_size = Some(infraternal_protocol::MAX_FRAME_LEN + 64);
            config.max_frame_size = Some(infraternal_protocol::MAX_FRAME_LEN + 64);
            let (client, server) = outer_pair(&https, config).await;
            return (
                Path::Plain(Box::new(client.into()), Vec::new().into()),
                Path::Plain(Box::new(server.into()), Vec::new().into()),
            );
        }
        let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
        let (client, server) = outer_pair(&https, carrier_config()).await;
        let roots = [agent.root.clone()];
        let acceptor = remote_tls::server_config(&leaf, &roots).unwrap();
        let connector = remote_tls::client_config(&agent.identity, &roots).unwrap();
        let accepting = tokio::spawn(async move {
            remote_tls::accept_over(WebSocketCarrier::new(server).into_carrier(), &acceptor)
                .await
                .unwrap()
        });
        let dialed = remote_tls::dial_over(
            WebSocketCarrier::new(client).into_carrier(),
            "localhost",
            &connector,
        )
        .await
        .unwrap();
        let accepted = accepting.await.unwrap();
        (Path::Inner(dialed.channel), Path::Inner(accepted.channel))
    }

    /// Bulk throughput (agent to server, 16 KiB frames) and a 64-byte frame
    /// echo, on the data path before (`plain`) and with the inner TLS layer.
    /// Prints MB/s, process CPU per MB (both ends) and the echo round trip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "bench: run on the perf VM"]
    async fn bench_https_link_data_path() {
        for inner in [false, true] {
            let name = if inner { "inner_tls" } else { "plain" };
            let (agent, server) = paths(inner).await;
            let (agent, server) = (Arc::new(agent), Arc::new(server));
            let frame = vec![0x5a; 16 * 1024];
            let total: usize = 256 << 20;
            let receiver = {
                let server = server.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0; 16 * 1024];
                    let mut left = total;
                    while left > 0 {
                        let take = left.min(buffer.len());
                        server.read_exact(&mut buffer[..take]).await;
                        left -= take;
                    }
                })
            };
            let cpu = cpu_us();
            let started = std::time::Instant::now();
            for _ in 0..total / frame.len() {
                agent.write(&frame).await;
            }
            receiver.await.unwrap();
            let elapsed = started.elapsed();
            let cpu = cpu_us() - cpu;
            let megabytes = (total >> 20) as f64;
            println!(
                "BENCH bulk path={name} mb={megabytes} mb_per_s={:.0} cpu_us_per_mb={:.0}",
                megabytes / elapsed.as_secs_f64(),
                cpu as f64 / megabytes
            );

            let echo = {
                let server = server.clone();
                tokio::spawn(async move {
                    let mut small = [0; 64];
                    for _ in 0..20_000 {
                        server.read_exact(&mut small).await;
                        server.write(&small).await;
                    }
                })
            };
            let mut samples = Vec::with_capacity(20_000);
            let small = [0x33; 64];
            let mut back = [0; 64];
            let cpu = cpu_us();
            for _ in 0..20_000 {
                let started = std::time::Instant::now();
                agent.write(&small).await;
                agent.read_exact(&mut back).await;
                samples.push(started.elapsed().as_nanos());
            }
            let cpu = (cpu_us() - cpu) as f64 / 20_000.0;
            echo.await.unwrap();
            let (median, p90) = percentiles(&mut samples);
            println!(
                "BENCH echo path={name} frames=20000 rtt_median_us={:.1} rtt_p90_us={:.1} cpu_us_per_round_trip={cpu:.1}",
                median as f64 / 1000.0,
                p90 as f64 / 1000.0
            );
        }
    }
}

/// A real WebSocket pair over loopback, configured as the HTTPS fallback
/// configures it (`carrier_config`): (agent side, server side). The outer TLS
/// is not under test here, so the pair runs on plain TCP.
async fn websocket_pair() -> (
    tokio_tungstenite::WebSocketStream<TcpStream>,
    tokio_tungstenite::WebSocketStream<TcpStream>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        tokio_tungstenite::accept_async_with_config(
            socket,
            Some(remote_websocket::carrier_config()),
        )
        .await
        .unwrap()
    });
    let socket = TcpStream::connect(address).await.unwrap();
    let (client, _) = tokio_tungstenite::client_async_with_config(
        "ws://localhost/remote/agent",
        socket,
        Some(remote_websocket::carrier_config()),
    )
    .await
    .unwrap();
    (client, server.await.unwrap())
}

/// A raw TLS client for one probe: it trusts `roots`, presents `identity` when
/// given, offers only `alpn`, and stays on TLS 1.2 when `tls12`. It is built
/// by hand, not with `client_config`, so each case can break one rule.
fn probe_client(
    roots: &[X509],
    identity: Option<&Identity>,
    alpn: &[u8],
    tls12: bool,
    groups: &str,
) -> SslConnector {
    use openssl::{
        ssl::{SslVerifyMode, SslVersion},
        x509::store::X509StoreBuilder,
    };
    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
    let mut trust = X509StoreBuilder::new().unwrap();
    for root in roots {
        trust.add_cert(root.clone()).unwrap();
    }
    builder.set_cert_store(trust.build());
    builder.set_verify(SslVerifyMode::PEER);
    if let Some(identity) = identity {
        builder.set_certificate(&identity.certificate).unwrap();
        builder.set_private_key(&identity.key).unwrap();
    }
    builder.set_alpn_protos(alpn).unwrap();
    builder.set_groups_list(groups).unwrap();
    if tls12 {
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
    }
    builder.build()
}

/// What the server side of one probe handshake accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Accepted {
    /// An ordinary host link.
    Host,
    /// The certificate-free recovery exchange.
    Recovery,
}

/// Which server acceptor a probe runs against.
#[derive(Clone, Copy, Debug)]
enum Acceptor {
    /// `accept_over`, as the TCP/TLS listener and older callers use it.
    Plain,
    /// `accept_over_recovery_aware`, as production `/remote/agent` uses it
    /// when the listeners run recovery (#1053).
    RecoveryAware,
}

/// Run the server side of the inner handshake with `acceptor` over one real
/// WebSocket carrier, and the client side as a bare TLS connect over the
/// other end. Returns (what the server accepted, whether the client finished
/// its TLS handshake).
///
/// The client is a bare connect, not `dial_over`, on purpose: `dial_over` also
/// requires `infraternal/1` as the negotiated ALPN, so it would report every
/// recovery-ALPN handshake as a failure, even one the TLS layer completed.
async fn inner_handshake(
    config: &remote_tls::ServerConfig,
    client: &SslConnector,
    acceptor: Acceptor,
) -> (io::Result<Accepted>, bool) {
    let (agent_socket, server_socket) = websocket_pair().await;
    let carrier = WebSocketCarrier::new(server_socket).into_carrier();
    let server = async move {
        match acceptor {
            Acceptor::Plain => remote_tls::accept_over(carrier, config)
                .await
                .map(|_| Accepted::Host),
            Acceptor::RecoveryAware => {
                match remote_tls::accept_over_recovery_aware(carrier, config).await {
                    Ok(remote_tls::AcceptedOver::Host(..)) => Ok(Accepted::Host),
                    Ok(remote_tls::AcceptedOver::Recovery(_)) => Ok(Accepted::Recovery),
                    Err((error, _)) => Err(error),
                }
            }
        }
    };
    let ssl = client.configure().unwrap().into_ssl("localhost").unwrap();
    let mut stream =
        tokio_openssl::SslStream::new(ssl, WebSocketCarrier::new(agent_socket).into_carrier())
            .unwrap();
    let client_completes = std::pin::Pin::new(&mut stream).connect();
    let (server, client_completes) = tokio::join!(server, client_completes);
    (server, client_completes.is_ok())
}

/// The ALPN list a probe offers for certificate recovery.
const RECOVERY_ALPN: &[u8] = b"\x1dinfraternal/remote-recovery/1";
/// The ALPN list a probe offers for an ordinary link.
const HOST_ALPN: &[u8] = b"\x0dinfraternal/1";

/// The production `/remote/agent` acceptor is `recovery_server_config`, which
/// offers the recovery ALPN as well as `infraternal/1` (`start_with_recovery`,
/// runtime.rs). Over the WebSocket, only a valid enrolled host may get a link,
/// and only a certificate-free peer that speaks the recovery ALPN may reach
/// recovery. J1232 found this matrix unpinned once, so it runs through both
/// acceptors: `accept_over` refuses every peer but the valid host, including a
/// recovery peer; `accept_over_recovery_aware`, which production
/// `/remote/agent` calls (#1053), also hands the certificate-free recovery peer
/// to recovery, and nothing else.
///
/// Each row says whether the client finishes its own TLS handshake. For a
/// TLS 1.3 client that is true even when the server refuses, because the
/// server's check runs after the client has sent its Finished. A TLS 1.2-only
/// client must fail at the handshake, since the server speaks TLS 1.3 only.
#[tokio::test]
async fn recovery_aware_acceptor_admits_only_a_valid_host_over_the_websocket() {
    const RECOVERY: &[u8] = RECOVERY_ALPN;
    const HOST: &[u8] = HOST_ALPN;
    let (material, agent, _store, foreign) = setup().await;
    let leaf = crate::server_leaf::issue(&material, "localhost", None, now()).unwrap();
    let roots = std::slice::from_ref(&agent.root);
    let config = remote_tls::recovery_server_config(&leaf, roots).unwrap();
    let host = Some(&agent.identity);
    let foreign = Some(&foreign);
    // (case, client, client completes its handshake, what `accept_over` accepts,
    // what `accept_over_recovery_aware` accepts; `None` is a refusal)
    let cases = [
        (
            "infraternal/1, valid host limited to X25519",
            probe_client(roots, host, HOST, false, "X25519"),
            false,
            None,
            None,
        ),
        (
            "recovery ALPN, no certificate",
            probe_client(roots, None, RECOVERY, false, "X25519MLKEM768"),
            true,
            None,
            Some(Accepted::Recovery),
        ),
        (
            "recovery ALPN, foreign-CA certificate",
            probe_client(roots, foreign, RECOVERY, false, "X25519MLKEM768"),
            true,
            None,
            None,
        ),
        (
            "recovery ALPN, valid host certificate",
            probe_client(roots, host, RECOVERY, false, "X25519MLKEM768"),
            true,
            None,
            None,
        ),
        (
            "infraternal/1, no certificate",
            probe_client(roots, None, HOST, false, "X25519MLKEM768"),
            true,
            None,
            None,
        ),
        (
            "infraternal/1, foreign-CA certificate",
            probe_client(roots, foreign, HOST, false, "X25519MLKEM768"),
            true,
            None,
            None,
        ),
        (
            "infraternal/1, TLS 1.2 only",
            probe_client(roots, host, HOST, true, "X25519MLKEM768"),
            false,
            None,
            None,
        ),
        (
            "infraternal/1, valid host certificate",
            probe_client(roots, host, HOST, false, "X25519MLKEM768"),
            true,
            Some(Accepted::Host),
            Some(Accepted::Host),
        ),
    ];
    for (case, client, client_completes, plain, aware) in cases {
        for (acceptor, expected) in [(Acceptor::Plain, plain), (Acceptor::RecoveryAware, aware)] {
            let (server, completed) = inner_handshake(&config, &client, acceptor).await;
            assert_eq!(
                completed, client_completes,
                "{case}, {acceptor:?}: client TLS handshake"
            );
            match expected {
                Some(accepted) => assert_eq!(
                    server.unwrap_or_else(|error| panic!("{case}, {acceptor:?}: refused: {error}")),
                    accepted,
                    "{case}, {acceptor:?}"
                ),
                None => assert_eq!(
                    server.as_ref().err().map(io::Error::kind),
                    Some(io::ErrorKind::PermissionDenied),
                    "{case}, {acceptor:?}: server must refuse with the transport's denial"
                ),
            }
        }
    }
}

/// Open `path` on the web port at `app`, run `client`'s TLS inside the
/// WebSocket and, once its handshake completes, send one well-formed recovery
/// challenge request whose fields are all wrong. Returns whether the server
/// answered with a recovery frame: a route that serves recovery answers such a
/// request with a denial, and a route that refuses closes without a word.
async fn recovery_answered(
    app: SocketAddr,
    https: &X509,
    path: &str,
    client: &SslConnector,
) -> bool {
    let carrier = remote_websocket::open_carrier(
        &format!("https://localhost:{}", app.port()),
        path,
        Some(https),
        false,
    )
    .await
    .expect("the web port upgrades the WebSocket");
    let ssl = client.configure().unwrap().into_ssl("localhost").unwrap();
    let mut stream = tokio_openssl::SslStream::new(ssl, carrier).unwrap();
    if std::pin::Pin::new(&mut stream).connect().await.is_err() {
        return false;
    }
    let request = infraternal_plugin_remote::remote_recovery::RecoveryRequest::Challenge {
        host_id: Uuid::nil(),
        predecessor_fingerprint: [0; 32],
        request_id: [0; 32],
        csr_digest: [0; 32],
        request_signature: vec![0; 64],
    };
    let payload = serde_json::to_vec(&request).unwrap();
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    // The carrier buffers writes until a flush, as the TLS channel's own
    // writer flushes after every frame; without it the request never leaves.
    if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
        return false;
    }
    let mut length = [0; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut length)).await,
        Ok(Ok(_))
    )
}

/// The web port serves certificate recovery on `/remote/agent` only, and only
/// to a peer that offers the recovery ALPN with no certificate (#1053). The
/// same request on `/remote/device`, whose module doc says it never serves
/// recovery, gets no answer; neither does a peer on `/remote/agent` that
/// offers the recovery ALPN while presenting a valid host certificate. The
/// first case is the control: it shows the probe reaches the service at all.
#[tokio::test]
async fn the_web_port_serves_recovery_only_to_a_certificate_free_peer_on_remote_agent() {
    let recovering = Recovering::start_locked(now() + 3600).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering.serve(&leaf).await;
    let https = &recovering.https.certificate;
    let roots = std::slice::from_ref(&recovering.root);
    let free_peer = probe_client(roots, None, RECOVERY_ALPN, false, "X25519MLKEM768");
    let certified = probe_client(
        roots,
        Some(&recovering.expired),
        RECOVERY_ALPN,
        false,
        "X25519MLKEM768",
    );
    assert!(
        recovery_answered(server.app, https, "/remote/agent", &free_peer).await,
        "a certificate-free recovery peer on /remote/agent reaches recovery"
    );
    assert!(
        !recovery_answered(server.app, https, "/remote/device", &free_peer).await,
        "/remote/device never serves recovery"
    );
    assert!(
        !recovery_answered(server.app, https, "/remote/agent", &certified).await,
        "a recovery peer that presents a certificate is refused"
    );
}

/// A certificate-free peer's inner TLS session inside the web port's
/// WebSocket, with that WebSocket within reach for raw frames.
type RecoveryPeer = tokio_openssl::SslStream<WebSocketCarrier<tokio_openssl::SslStream<TcpStream>>>;

/// Open `/remote/agent` on the web port at `app` and finish `client`'s TLS
/// handshake inside it, then hold the connection without sending a byte, as a
/// slow or hostile recovery peer would. `None` when the server refused the
/// upgrade or the handshake. The outer HTTPS session is not under test, so
/// this peer does not check the web port's certificate.
async fn silent_peer(app: SocketAddr, client: &SslConnector) -> Option<RecoveryPeer> {
    let tcp = TcpStream::connect(app).await.ok()?;
    let mut outer = SslConnector::builder(SslMethod::tls_client()).unwrap();
    outer.set_verify(SslVerifyMode::NONE);
    outer.set_alpn_protos(b"\x08http/1.1").unwrap();
    let ssl = outer
        .build()
        .configure()
        .unwrap()
        .into_ssl("localhost")
        .unwrap();
    let mut outer = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
    std::pin::Pin::new(&mut outer).connect().await.ok()?;
    let (socket, _) = tokio_tungstenite::client_async_with_config(
        format!("wss://localhost:{}/remote/agent", app.port()),
        outer,
        Some(carrier_config()),
    )
    .await
    .ok()?;
    let ssl = client.configure().unwrap().into_ssl("localhost").unwrap();
    let mut stream = tokio_openssl::SslStream::new(ssl, WebSocketCarrier::new(socket)).unwrap();
    std::pin::Pin::new(&mut stream).connect().await.ok()?;
    Some(stream)
}

/// The certificate-free recovery client every case here uses.
fn free_peer(recovering: &Recovering) -> SslConnector {
    probe_client(
        std::slice::from_ref(&recovering.root),
        None,
        RECOVERY_ALPN,
        false,
        "X25519MLKEM768",
    )
}

/// Route limits with one recovery pool of `recovery` slots in all and
/// `per_source` per network, and a first-request wait long enough that no
/// case here runs into it.
fn recovery_limits(recovery: usize, per_source: usize) -> crate::remote_agent_http::TestLimits {
    crate::remote_agent_http::TestLimits {
        recovery,
        recovery_per_source: per_source,
        first_frame: Duration::from_secs(30),
        ..production_limits()
    }
}

/// A recovery exchange gives back its link handshake slots as soon as it
/// takes a recovery slot (#1053): with one link handshake slot in all and one
/// per source, a silent recovery peer that waits in its exchange leaves that
/// slot free, so a device from the same address links while it waits.
#[tokio::test]
async fn a_waiting_recovery_peer_leaves_the_only_link_slot_free() {
    let recovering = Recovering::start_locked(now() + 3600).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let limits = crate::remote_agent_http::TestLimits {
        link: 1,
        link_per_source: 1,
        ..recovery_limits(crate::remote_agent_http::RECOVERY_SLOTS, 1)
    };
    let server = recovering
        .serve_limited(&leaf, &limits, Arc::default())
        .await;
    let https = &recovering.https.certificate;
    let held = silent_peer(server.app, &free_peer(&recovering))
        .await
        .expect("the recovery peer reaches the server");
    // sleep: let the server finish the peer's handshake and move it to a recovery slot.
    tokio::time::sleep(Duration::from_millis(300)).await;
    recovering
        .agent(copy(&recovering.expired))
        .admitted(server.app, https)
        .await
        .expect("a device links while a recovery peer waits in its exchange");
    drop(held);
}

/// The recovery pool holds both of its limits (#1053): one exchange per source
/// network at a time, and no more than the pool's size in all. While one
/// silent peer holds a slot, a second recovery from the same address gets no
/// answer when only the per-network limit stops it, and also when only the
/// pool's size does. Once the holder leaves, the same request is answered,
/// which shows the request itself would have reached the service.
#[tokio::test]
async fn the_recovery_pool_holds_its_per_network_and_total_limits() {
    let recovering = Recovering::start_locked(now() + 3600).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let https = &recovering.https.certificate;
    let client = free_peer(&recovering);
    // (limits, which limit the holder fills)
    for (limits, full) in [
        (recovery_limits(2, 1), "its network's one slot"),
        (recovery_limits(1, 2), "the pool's one slot"),
    ] {
        let server = recovering
            .serve_limited(&leaf, &limits, Arc::default())
            .await;
        let held = silent_peer(server.app, &client)
            .await
            .expect("the holder reaches the server");
        // sleep: let the server move the holder to its recovery slot.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !recovery_answered(server.app, https, "/remote/agent", &client).await,
            "a recovery is turned away while the holder fills {full}"
        );
        drop(held);
        // sleep: let the server see the holder leave and give its slot back.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            recovery_answered(server.app, https, "/remote/agent", &client).await,
            "the same recovery is answered once {full} is free"
        );
    }
}

/// A recovery peer that stays silent after its handshake loses its slot after
/// `RECOVERY_FIRST_FRAME` (2 s), not the 5 s every later frame gets (#1053),
/// and a device whose leaf expired, waiting behind it for the only recovery
/// slot, still recovers and links.
#[tokio::test]
async fn a_silent_recovery_peer_is_cut_off_and_a_device_still_recovers() {
    let recovering = Recovering::start().await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let limits = crate::remote_agent_http::TestLimits {
        first_frame: crate::remote_agent_http::RECOVERY_FIRST_FRAME,
        ..recovery_limits(1, 1)
    };
    let server = recovering
        .serve_limited(&leaf, &limits, Arc::default())
        .await;
    let mut held = silent_peer(server.app, &free_peer(&recovering))
        .await
        .expect("the silent peer reaches the server");
    let client = recovering.client(&server);
    let mut byte = [0; 1];
    // A fixed bound, not one derived from the constant: 2 s plus a margin,
    // and still under the 5 s every later frame gets.
    let cut = tokio::time::timeout(Duration::from_secs(4), held.read(&mut byte)).await;
    assert!(
        matches!(cut, Ok(Ok(0) | Err(_))),
        "the server kept a silent recovery peer past its first-request wait: {cut:?}"
    );
    until_online(
        &server.hosts,
        recovering.host,
        true,
        Duration::from_secs(30),
        "the device recovers once the silent peer is cut off, and links",
    )
    .await;
    assert!(
        client.published().is_some(),
        "recovery published the new leaf"
    );
}

/// Taking a recovery slot spends the source's recovery budget even when the
/// peer never sends a request (#1053): after `MAX_SOURCE_ATTEMPTS` silent
/// handshakes from one address within the minute, a recovery request from it
/// gets no answer, though no request was ever read and every slot is free
/// again.
#[tokio::test]
async fn silent_recovery_handshakes_spend_the_source_budget() {
    let recovering = Recovering::start_locked(now() + 3600).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering
        .serve_limited(
            &leaf,
            &recovery_limits(crate::remote_agent_http::RECOVERY_SLOTS, 1),
            Arc::default(),
        )
        .await;
    let https = &recovering.https.certificate;
    let client = free_peer(&recovering);
    // The first peer takes the only slot for its address and holds it, since
    // the first-request wait here is 30 s. Every later one is charged and then
    // refused for want of a slot, so the server closes it at once. Waiting for
    // that close proves the server reached the charge. Returning from the
    // client's handshake does not prove it: the client's last flight may still
    // be unread, and a peer dropped at that point never takes a slot.
    let holder = silent_peer(server.app, &client)
        .await
        .expect("the first silent peer finishes its handshake");
    for attempt in 1..crate::remote_recovery::MAX_SOURCE_ATTEMPTS {
        let mut peer = silent_peer(server.app, &client)
            .await
            .expect("each silent peer finishes its handshake");
        let mut byte = [0; 1];
        let closed = tokio::time::timeout(Duration::from_secs(4), peer.read(&mut byte)).await;
        assert!(
            matches!(closed, Ok(Ok(0) | Err(_))),
            "silent peer {attempt} was not refused while the first held the slot: {closed:?}"
        );
    }
    drop(holder);
    // sleep: let the server see the holder leave and give its slot back.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !recovery_answered(server.app, https, "/remote/agent", &client).await,
        "silent handshakes spent the source's recovery budget"
    );
}

/// A recovery peer never proved a key, so after its handshake the read budget
/// is raised by `RECOVERY_READ_BUDGET`, not lifted (#1053): WebSocket pings
/// count against it, and a ping flood ends the socket once it is spent. Every
/// ping answered would mean the budget was lifted; fewer than 32 KiB of pings
/// answered would mean it was never raised past the handshake's 16 KiB. The
/// bounds are fixed numbers, not read from the constants under test.
#[tokio::test]
async fn a_recovery_peer_ping_flood_ends_at_its_read_budget() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    /// More pings than the budget can hold: 1500 frames of 131 bytes are
    /// about 192 KiB, more than twice the at most 88 KiB allowed.
    const PINGS: usize = 1500;
    /// More than the handshake's own read budget allows, so the budget must
    /// have been raised for the exchange.
    const RAISED_AT_LEAST: usize = 32 * 1024;
    /// A margin over the 88 KiB the handshake and recovery budgets allow.
    const RAISED_AT_MOST: usize = 96 * 1024;
    let recovering = Recovering::start_locked(now() + 3600).await;
    let leaf = crate::server_leaf::issue(&recovering.material, "localhost", None, now()).unwrap();
    let server = recovering
        .serve_limited(
            &leaf,
            &recovery_limits(crate::remote_agent_http::RECOVERY_SLOTS, 1),
            Arc::default(),
        )
        .await;
    let mut peer = silent_peer(server.app, &free_peer(&recovering))
        .await
        .expect("the recovery peer reaches the server");
    let socket = peer.get_mut().get_mut();
    let payload = bytes::Bytes::from_static(&[0x42; 125]);
    let mut pongs = 0;
    'flood: for _ in 0..PINGS {
        if socket.send(Message::Ping(payload.clone())).await.is_err() {
            break;
        }
        loop {
            match tokio::time::timeout(Duration::from_secs(2), socket.next()).await {
                Ok(Some(Ok(Message::Pong(_)))) => {
                    pongs += 1;
                    break;
                }
                // The server's TLS session tickets and keepalives are not answers.
                Ok(Some(Ok(Message::Binary(_) | Message::Ping(_)))) => {}
                _ => break 'flood,
            }
        }
    }
    assert!(
        pongs < PINGS,
        "every ping was answered: the budget was lifted"
    );
    assert!(
        pongs * 131 > RAISED_AT_LEAST,
        "answered only {pongs} pings: the read budget was not raised for recovery"
    );
    assert!(
        pongs * 131 <= RAISED_AT_MOST,
        "answered {pongs} pings, past the recovery read budget"
    );
}
