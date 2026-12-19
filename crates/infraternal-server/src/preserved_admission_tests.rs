//! Admission behaviour kept through the removal of the server-driven add-device and root
//! upgrade flows (#1140, #1141, plan §5.2), on the new schema: a device's live link
//! replaced from QUIC to the web port's WebSocket and back, through real leg-B
//! listeners and a real `/remote/agent` route on loopback.
use super::*;

/// The `client_info` the device sends in each Hello here.
const DEVICE: &str = "preserved-admission-device";

/// The device's QUIC link to `address` as `node`, trusting `root`, its Hello answered by
/// the server: the endpoint and connection that keep the link alive, and its control stream.
async fn quic_link(
    address: SocketAddr,
    node: &Identity,
    root: &X509,
) -> (quinn::Endpoint, quinn::Connection, NativeChannel) {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        remote_quic::client_config(node, std::slice::from_ref(root)).unwrap(),
    );
    let connection = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(address, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (send, receive) = connection.open_bi().await.unwrap();
    let channel = NativeChannel::control(send, receive).unwrap();
    let hello = Frame::Hello {
        version: 1,
        caps: remote_quic::REMOTE_WRITER_BINDING,
        client_info: DEVICE,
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

/// The device's link through the web port's `/remote/agent` at `endpoint`, as `node`
/// trusting `root`, its Hello answered by the server.
async fn websocket_link(
    endpoint: SocketAddr,
    node: &Identity,
    root: &X509,
) -> crate::remote_agent_http::tests::HostLink {
    let mut link = crate::remote_agent_http::tests::HostLink::dial(endpoint, node, root)
        .await
        .unwrap();
    link.send(&crate::remote_agent_http::tests::hello(DEVICE))
        .await
        .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(5), link.next())
        .await
        .expect("the server answers the WebSocket link's Hello")
        .unwrap();
    assert!(matches!(answer.frame, Frame::Hello { version: 1, .. }));
    link
}

/// What the registry holds for device `host` now: how many entries it has in all, the
/// generation of the device's current link, the channel its one durable actor takes links
/// from, and whether that link is a QUIC one.
async fn registration(
    hosts: &RemoteHosts,
    host: Uuid,
) -> (usize, Uuid, mpsc::Sender<RemoteLink>, bool) {
    let registry = hosts.0.lock().await;
    let entry = &registry[&host];
    (
        registry.len(),
        entry.generation,
        entry.accepts.clone(),
        entry.native.is_some(),
    )
}

/// A device's live link replaced from QUIC to the web port's WebSocket and back to QUIC
/// keeps exactly one registration: one registry entry, the same durable actor (the same
/// channel it takes links from), and each time a new link generation, which is the
/// control that a replacement really happened (#1140 preserved behaviour). QUIC is left
/// before the WebSocket link, since a WebSocket link never pushes aside a QUIC link that
/// still answers (#1086).
#[tokio::test]
async fn live_transport_replacement_keeps_one_registration() {
    let (leaf, node, root, _) = super::identities();
    let (store, _pool, host, _) = super::revocation::admitted_store(&node, &root).await;
    let hosts = RemoteHosts::default();
    let listeners = RemoteListeners::start(
        "127.0.0.1:0".parse().unwrap(),
        &leaf,
        std::slice::from_ref(&root),
        store.clone(),
        hosts.clone(),
    )
    .await
    .unwrap();
    let app = crate::remote_agent_http::router(hosts.clone(), store)
        .into_make_service_with_connect_info::<SocketAddr>();
    let web_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = web_listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(web_listener, app).await;
    });
    let quic = listeners.local_addr().unwrap();

    let (first_endpoint, first_connection, _first_control) = quic_link(quic, &node, &root).await;
    let (count, on_quic, accepts, native) = registration(&hosts, host).await;
    assert_eq!((count, native), (1, true), "the QUIC link registers once");

    first_connection.close(0u32.into(), b"moved to the web port");
    first_endpoint.close(0u32.into(), b"moved to the web port");
    first_endpoint.wait_idle().await;
    let web_link = websocket_link(web_port, &node, &root).await;
    let (count, on_web, actor, native) = registration(&hosts, host).await;
    assert_eq!(
        (count, native),
        (1, false),
        "the WebSocket link registers once"
    );
    assert_ne!(on_web, on_quic, "the WebSocket link replaced the QUIC one");
    assert!(
        actor.same_channel(&accepts),
        "the WebSocket link got a new registration instead of the device's"
    );

    let (_second_endpoint, _second_connection, _second_control) =
        quic_link(quic, &node, &root).await;
    let (count, back, actor, native) = registration(&hosts, host).await;
    assert_eq!(
        (count, native),
        (1, true),
        "the QUIC link registers once again"
    );
    assert_ne!(
        back, on_web,
        "the QUIC link took over from the WebSocket one"
    );
    assert!(
        actor.same_channel(&accepts),
        "the return to QUIC got a new registration instead of the device's"
    );
    assert!(hosts.binding(host).await.is_some());
    drop(web_link);
    server.abort();
}
