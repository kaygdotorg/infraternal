//! Check refusal logging on the two relay listeners with real TLS on loopback.
#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_relay::{
    relay::{Limits, Relay},
    testing::{Authority, Purpose},
    tls,
    wire::HostId,
};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::AsyncWriteExt;
use tracing_subscriber::util::SubscriberInitExt;

/// The name on the disposable relay certificate.
const NAME: &str = "relay.mesh.test";

/// Let the tracing formatter append to a buffer the test can inspect.
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    /// Add the formatter's bytes to the shared test buffer.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    /// Bytes are already visible in memory after a write.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Keep the trusted relay roots while choosing which node certificate to present.
fn tls_client(ca: &mut Authority, reason: &str) -> rustls::ClientConfig {
    let purpose = Purpose::Host(HostId([4; 16]));
    let enrolled = ca.issue(purpose);
    let mut roots = rustls::RootCertStore::empty();
    for root in &enrolled.roots {
        roots.add(root.clone()).unwrap();
    }
    let leaf = if reason == "certificate rejected" {
        Authority::new().issue(purpose)
    } else {
        enrolled
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(leaf.chain, leaf.key)
    .unwrap();
    config.alpn_protocols = vec![if reason == "ALPN mismatch" {
        b"h3".to_vec()
    } else {
        tls::ALPN.to_vec()
    }];
    config
}

/// Send one refused connection over the selected carrier.
async fn refused(relay: &Relay, config: rustls::ClientConfig, quic: bool, malformed: bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        if quic {
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config).unwrap();
            let attempt = endpoint
                .connect_with(
                    quinn::ClientConfig::new(Arc::new(crypto)),
                    relay.local_addr().unwrap(),
                    NAME,
                )
                .unwrap();
            if let Ok(connection) = attempt.await {
                if malformed {
                    let (mut send, _recv) = connection.open_bi().await.unwrap();
                    send.write_all(b"oops").await.unwrap();
                }
                let _ = connection.closed().await;
            }
        } else {
            let (near, far) = tokio::io::duplex(16 * 1024);
            let accept = relay.stream_acceptor();
            let server = tokio::spawn(async move {
                accept.serve(far, "127.0.0.1".parse().unwrap()).await;
            });
            let attempt = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(rustls::pki_types::ServerName::try_from(NAME).unwrap(), near);
            // A TLS 1.3 client can finish first. Keep the pipe open until the
            // relay has flushed its handshake and processed the refusal.
            let mut stream = attempt.await.ok();
            if malformed {
                let stream = stream
                    .as_mut()
                    .expect("the malformed hello fixture completed TLS");
                stream.write_all(b"oops").await.unwrap();
                stream.flush().await.unwrap();
            }
            server.await.unwrap();
            drop(stream);
        }
        // Quinn can deliver the peer's close before the accept task has logged it.
        tokio::task::yield_now().await;
    })
    .await
    .expect("the refused attempt ends");
}

/// Each carrier identifies all three failures. A second refusal on either
/// carrier shares the first refusal's rate limit.
#[tokio::test]
async fn refusal_log_identifies_reason_and_shares_rate_limit() {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let _guard = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || Log(writer.clone()))
        .set_default();
    for quic in [false, true] {
        for reason in ["ALPN mismatch", "certificate rejected", "malformed hello"] {
            let mut ca = Authority::new();
            let relay = Relay::start(
                "127.0.0.1:0".parse().unwrap(),
                ca.issue(Purpose::Relay(NAME)),
                Limits::default(),
                Arc::new(|_| true),
            )
            .unwrap();
            refused(
                &relay,
                tls_client(&mut ca, reason),
                quic,
                reason == "malformed hello",
            )
            .await;
            refused(&relay, tls_client(&mut ca, "ALPN mismatch"), !quic, false).await;
            relay.close().await;
            let log = String::from_utf8(std::mem::take(&mut *buffer.lock().unwrap())).unwrap();
            let entries: Vec<_> = log
                .lines()
                .filter(|line| line.contains("relay connection refused"))
                .collect();
            assert_eq!(entries.len(), 1, "QUIC={quic}, {reason}. Log: {log}");
            assert!(
                entries[0].contains(reason),
                "QUIC={quic}, {reason}. Log: {log}"
            );
        }
    }
}
