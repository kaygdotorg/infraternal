//! Check release and reallocation of synthetic plaintext across the HTTP proxy.
#![cfg(all(target_os = "linux", feature = "credential-proxy"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use infraternal_plugin_secrets::{proxy_tls, test_support::proxy};
use infraternal_shim::plaintext_probe::PlaintextProbe;
use std::{convert::Infallible, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    runtime::{Builder, Runtime},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

/// Only this test binary installs the scanning system allocator.
#[global_allocator]
static ALLOCATOR: PlaintextProbe = PlaintextProbe;

/// Synthetic data repeated across TLS records and carried in both HTTP directions.
const MARKER: &[u8] = b"proxy-mark-e4bf80322d71";
/// A body that crosses several record and HTTP buffer boundaries.
const COPIES: usize = 12_000;

/// Both fixture runtimes stay on their own thread throughout the exchange.
fn runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

/// A raw client sends the marker in a parsed header name, value, and long body.
async fn client(node: SocketAddr, pin: [u8; 32]) {
    let mut socket = proxy_tls::connect(node, pin).await.unwrap();
    let head = format!(
        "POST /use HTTP/1.1\r\nHost: localhost\r\nx-{}: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        std::str::from_utf8(MARKER).unwrap(),
        std::str::from_utf8(MARKER).unwrap(),
        COPIES * MARKER.len()
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    let body = Zeroizing::new(MARKER.repeat(COPIES));
    socket.write_all(&body).await.unwrap();
    socket.flush().await.unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(
        response
            .windows(MARKER.len())
            .filter(|bytes| *bytes == MARKER)
            .count(),
        2
    );
}

/// The origin verifies it received the body and returns a marked header and body.
async fn origin(listener: TcpListener, tls: TlsAcceptor) {
    let (socket, _) = listener.accept().await.unwrap();
    let stream = tls.accept(socket).await.unwrap();
    let service = service_fn(|message: Request<Incoming>| async {
        let body = message.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), COPIES * MARKER.len());
        assert!(
            body.as_chunks::<{ MARKER.len() }>()
                .0
                .iter()
                .all(|bytes| bytes.as_slice() == MARKER)
        );
        let response = Response::builder()
            .header("x-origin-proof", MARKER)
            .body(Full::new(Bytes::from_static(MARKER)))
            .unwrap();
        Ok::<_, Infallible>(response)
    });
    hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await
        .unwrap();
}

/// The scanner must catch an ordinary release and see no marker in the real exchange.
#[test]
fn proxy_http_and_tls_release_without_plaintext() {
    let ((), control_hits) = PlaintextProbe::scan(MARKER, || {
        drop(std::hint::black_box(MARKER.to_vec()));
    });
    assert!(control_hits > 0, "heap scanning control missed its marker");

    let proxy_runtime = runtime();
    let node = proxy_runtime.block_on(async { TcpListener::bind("127.0.0.1:0").await.unwrap() });
    let node_address = node.local_addr().unwrap();
    let (node_tls, _, pin) = proxy::identity().unwrap();
    let (origin_tls, cert, _) = proxy::identity().unwrap();
    let (send_address, origin_address) = std::sync::mpsc::sync_channel(1);
    let peer = std::thread::spawn(move || {
        runtime().block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                send_address.send(listener.local_addr().unwrap()).unwrap();
                tokio::join!(client(node_address, pin), origin(listener, origin_tls));
            })
            .await
            .unwrap();
        });
    });
    let origin = origin_address
        .recv_timeout(Duration::from_secs(10))
        .unwrap();
    let (result, hits) = PlaintextProbe::scan(MARKER, || {
        proxy_runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                let (socket, _) = node.accept().await.unwrap();
                proxy::forward(&node_tls, socket, origin, cert).await
            })
            .await
        })
    });
    peer.join().unwrap();
    result.unwrap().unwrap();
    assert_eq!(hits, 0, "HTTP or TLS released a plaintext marker");
}
