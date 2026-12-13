//! Check refusal logging on the two relay listeners with real TLS on loopback.
use super::*;
#[cfg(unix)]
use crate::refusals::write_summary;
use crate::testing::{Authority, Purpose};
#[cfg(unix)]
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
        rustls::crypto::aws_lc_rs::default_provider(),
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

/// Closing a relay flushes the unfinished batch from both carriers. The child
/// uses the service stderr writer and waits for its completion signal.
#[cfg(unix)]
#[tokio::test]
async fn refusal_totals_reach_stderr() {
    use std::{io::Read, os::fd::OwnedFd, os::unix::net::UnixStream, process::Stdio};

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
        assert!(child.status.success(), "{child:?}");
        let expected =
            "relay connection refusals alpn_mismatch=2 certificate_rejected=2 malformed_hello=2\n";
        assert_eq!(child.stderr, expected.as_bytes());

        // Services can inherit a journal socket instead of a pipe.
        let (mut reader, writer) = UnixStream::pair().unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD, "1")
            .stderr(Stdio::from(OwnedFd::from(writer)))
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let mut stderr = String::new();
        reader.read_to_string(&mut stderr).unwrap();
        assert_eq!(stderr, expected);
        return;
    }

    let mut ca = Authority::new();
    let (written, done) = tokio::sync::oneshot::channel();
    let written = Mutex::new(Some(written));
    let reporter = Arc::new(
        Refusals::start(Duration::from_secs(60), move |counts| {
            let delivered = write_summary(counts);
            if let Some(written) = written.lock().unwrap().take() {
                let _ = written.send(());
            }
            delivered
        })
        .unwrap(),
    );
    let relay = relay_with_reporter(&mut ca, &reporter, Limits::default());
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
    relay.close().await;
    tokio::time::timeout(Duration::from_secs(5), done)
        .await
        .unwrap()
        .unwrap();
}

/// The exit message fits in the pipe even when the optional report does not.
#[cfg(target_os = "linux")]
#[test]
fn full_stderr_pipe_leaves_room_for_exit_diagnostic() {
    const CHILD: &str = "INFRATERNAL_RELAY_REFUSAL_PIPE_CHILD";
    const DIAGNOSTIC: &str = "infraternal agent failed: test exit";
    if std::env::var_os(CHILD).is_some() {
        let (finished, done) = std::sync::mpsc::channel();
        let reporter = Refusals::start(Duration::from_secs(60), move |counts| {
            let delivered = write_summary(counts);
            finished.send(()).unwrap();
            delivered
        })
        .unwrap();
        reporter.record(crate::refusals::Reason::Alpn);
        reporter.flush();

        // Try the exit diagnostic even if the reporter gets stuck. This is
        // the same stderr lock that the embedded CLI takes on error.
        let report = done.recv_timeout(Duration::from_secs(1));
        eprintln!("{DIAGNOSTIC}");
        report.expect("report writer returned without waiting for the pipe");
        return;
    }

    // At 82 bytes only the diagnostic fits. At 100 bytes either line
    // would fit on its own, so the reporter must leave that room alone.
    for room in [82, 100] {
        check_exit_diagnostic(CHILD, DIAGNOSTIC, room);
    }
}

/// Run the child without draining its stderr. Reap it even if the writer stalls.
#[cfg(target_os = "linux")]
fn check_exit_diagnostic(child_flag: &str, diagnostic: &str, room: usize) {
    use std::{
        io::{Read, Write},
        process::Stdio,
    };

    let (mut reader, mut writer) = std::io::pipe().unwrap();
    let filled = rustix::pipe::fcntl_getpipe_size(&writer).unwrap() - room;
    writer.write_all(&vec![b'x'; filled]).unwrap();
    let (_, module) = module_path!().split_once("::").unwrap();
    // Move the only write end to the child so that reading to EOF after exit
    // needs no drain or close from a second writer.
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{module}::full_stderr_pipe_leaves_room_for_exit_diagnostic"),
            "--nocapture",
        ])
        .env(child_flag, "1")
        .stderr(Stdio::from(writer))
        .spawn()
        .unwrap();
    wait_for_refusal_child(child);
    let mut output = Vec::new();
    reader.read_to_end(&mut output).unwrap();
    assert_eq!(&output[filled..], format!("{diagnostic}\n").as_bytes());
}

/// A skipped write retries even on a quiet relay. A refusal recorded while
/// the attempt is in flight joins the batch on its next try.
#[cfg(target_os = "linux")]
#[test]
fn congested_stderr_keeps_refusals_for_next_report() {
    use crate::refusals::Reason;
    use std::{
        io::{BufRead, Read, Write},
        process::Stdio,
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };

    const CHILD: &str = "INFRATERNAL_RELAY_REFUSAL_RETRY_CHILD";
    let Some(mode) = std::env::var_os(CHILD) else {
        let (_, module) = module_path!().split_once("::").unwrap();
        for mode in ["quiet", "new refusal"] {
            let (reader, mut writer) = std::io::pipe().unwrap();
            let capacity = rustix::pipe::fcntl_getpipe_size(&writer).unwrap();
            writer.write_all(&vec![b'x'; capacity]).unwrap();
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("{module}::congested_stderr_keeps_refusals_for_next_report"),
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .stdin(Stdio::from(reader))
                .stderr(Stdio::from(writer))
                .spawn()
                .unwrap();
            wait_for_refusal_child(child);
        }
        return;
    };

    let interval = Duration::from_millis(100);
    let wait = Duration::from_secs(2);
    let (finished, attempts) = std::sync::mpsc::channel();
    let (release, drained) = std::sync::mpsc::channel::<()>();
    let first_attempt = AtomicBool::new(true);
    let reporter = Refusals::start(interval, move |counts| {
        let delivered = write_summary(counts);
        finished.send(Instant::now()).unwrap();
        if first_attempt.swap(false, Ordering::Relaxed) {
            // Keep the first attempt in flight until the pipe is drained and
            // the optional new refusal is recorded.
            drained.recv_timeout(wait).unwrap();
        }
        delivered
    })
    .unwrap();
    reporter.record(Reason::Certificate);
    reporter.flush();
    attempts.recv_timeout(wait).unwrap();

    let stdin = std::io::stdin();
    let mut filled = vec![0; rustix::pipe::fcntl_getpipe_size(&stdin).unwrap()];
    stdin.lock().read_exact(&mut filled).unwrap();
    assert!(filled.iter().all(|&byte| byte == b'x'));
    let new_refusal = mode == "new refusal";
    if new_refusal {
        reporter.record(Reason::Hello);
        reporter.flush();
    }
    let released = Instant::now();
    release.send(()).unwrap();
    assert!(
        attempts
            .recv_timeout(wait)
            .unwrap()
            .duration_since(released)
            >= interval
    );

    let mut line = String::new();
    stdin.lock().read_line(&mut line).unwrap();
    let expected = format!(
        "relay connection refusals alpn_mismatch=0 certificate_rejected=1 malformed_hello={}\n",
        u8::from(new_refusal)
    );
    assert_eq!(line, expected);
}

/// Use a deadline so a stuck pipe writer cannot hang the test process.
#[cfg(target_os = "linux")]
fn wait_for_refusal_child(mut child: std::process::Child) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("exit diagnostic stalled while stderr had room for it");
        }
        // sleep: Poll the child up to the deadline without draining its pipe.
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "{status}");
}

/// Start a disposable role using the same reporter as its replacement.
fn relay_with_reporter(ca: &mut Authority, reporter: &Arc<Refusals>, limits: Limits) -> Relay {
    Relay::start_reporting(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        false,
        ca.issue(Purpose::Relay(NAME)),
        limits,
        Arc::new(|_| true),
        Some(reporter.clone()),
    )
    .unwrap()
}

/// Both relay generations share the writer. A stalled write leaves the
/// admission permit free and the next batch intact across replacement.
#[tokio::test]
async fn blocked_refusal_writer_survives_relay_replacement() {
    let mut ca = Authority::new();
    let (began, mut writes) = mpsc::unbounded_channel();
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let reporter = Arc::new(
        Refusals::start(Duration::ZERO, move |counts| {
            let _ = began.send(counts);
            let _ = blocked.recv();
            true
        })
        .unwrap(),
    );
    let limits = Limits {
        handshakes: 1,
        ..Limits::default()
    };
    let relay = relay_with_reporter(&mut ca, &reporter, limits);
    refused(&relay, tls_client(&mut ca, "ALPN mismatch"), false, false).await;
    let wait = Duration::from_secs(5);
    assert_eq!(
        tokio::time::timeout(wait, writes.recv()).await.unwrap(),
        Some([1, 0, 0])
    );

    refused(&relay, tls_client(&mut ca, "malformed hello"), false, true).await;
    tokio::time::timeout(wait, relay.close()).await.unwrap();
    let replacement = relay_with_reporter(&mut ca, &reporter, limits);
    refused(
        &replacement,
        tls_client(&mut ca, "malformed hello"),
        false,
        true,
    )
    .await;
    assert!(
        replacement
            .shared
            .pre_auth
            .try_acquire("127.0.0.1".parse().unwrap())
            .is_some()
    );
    drop(replacement);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), writes.recv())
            .await
            .is_err()
    );

    drop(release);
    assert_eq!(
        tokio::time::timeout(wait, writes.recv()).await.unwrap(),
        Some([0, 0, 2])
    );
}
