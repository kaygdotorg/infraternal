//! Check refusal logging on the two relay listeners with real TLS on loopback.
use super::*;
use crate::testing::{Authority, Purpose};
use std::process::Command;

/// Name on the disposable relay certificate.
const NAME: &str = "relay.mesh.test";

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

/// Both carriers contribute to the same minute. This child uses the default
/// relay constructor and the parent's stderr pipe, with no test log subscriber.
#[tokio::test]
async fn refusal_totals_reach_stderr() {
    const CHILD: &str = "INFRATERNAL_RELAY_REFUSAL_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let test = module_path!()
            .split_once("::")
            .map(|(_, path)| format!("{path}::refusal_totals_reach_stderr"))
            .unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(child.status.success(), "{:?}", child);
        let stderr = String::from_utf8(child.stderr).unwrap();
        assert_eq!(
            stderr.lines().collect::<Vec<_>>(),
            ["relay connection refusals alpn_mismatch=2 certificate_rejected=2 malformed_hello=2"]
        );
        return;
    }

    let mut ca = Authority::new();
    let relay = Relay::start(
        "127.0.0.1:0".parse().unwrap(),
        ca.issue(Purpose::Relay(NAME)),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    for quic in [false, true] {
        for reason in ["ALPN mismatch", "certificate rejected", "malformed hello"] {
            refused(
                &relay,
                tls_client(&mut ca, reason),
                quic,
                reason == "malformed hello",
            )
            .await;
        }
    }
    // Let the reporter register its timer before advancing the clock.
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    tokio::task::yield_now().await;
    relay.close().await;
}

/// A writer stalled on stderr cannot hold the refusal response or the relay's
/// only admission permit.
#[tokio::test]
async fn blocked_refusal_writer_leaves_admission_free() {
    let mut ca = Authority::new();
    let (began, mut writes) = mpsc::unbounded_channel();
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let blocked = Mutex::new(blocked);
    let relay = Relay::start_reporting(
        "127.0.0.1:0".parse().unwrap(),
        ca.issue(Purpose::Relay(NAME)),
        Limits {
            handshakes: 1,
            ..Limits::default()
        },
        Arc::new(|_| true),
        move |counts| {
            let _ = began.send(counts);
            let _ = blocked.lock().unwrap().recv();
        },
    )
    .unwrap();
    refused(&relay, tls_client(&mut ca, "ALPN mismatch"), false, false).await;
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    let wait = Duration::from_secs(5);
    assert_eq!(
        tokio::time::timeout(wait, writes.recv()).await.unwrap(),
        Some([1, 0, 0])
    );

    refused(&relay, tls_client(&mut ca, "malformed hello"), false, true).await;
    refused(&relay, tls_client(&mut ca, "malformed hello"), false, true).await;
    assert!(
        relay
            .shared
            .pre_auth
            .try_acquire("127.0.0.1".parse().unwrap())
            .is_some()
    );
    assert!(writes.try_recv().is_err());
    drop(release);
    relay.close().await;
}
