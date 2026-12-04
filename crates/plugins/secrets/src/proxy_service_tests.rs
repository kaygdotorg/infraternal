//! Tests that refusals on the service entry point are audited and never dial upstream.

use super::*;
use crate::{
    VaultId, VaultKey,
    proxy_policy::{Account, GrantScope},
    proxy_vault::{HostPolicy, Injection, KeyPolicy},
};

/// Configure the sole host list for the synthetic key.
fn key_policy(host: &str) -> KeyPolicy {
    let mut host_policy = HostPolicy::default();
    host_policy.mode = HostMode::Listed;
    host_policy.hosts.insert(
        host.to_owned(),
        crate::proxy_vault::HostDecision::Initial(true),
    );
    KeyPolicy {
        injection: Injection::Bearer,
        host_policy,
    }
}

/// Spending a choice survives both an expired bearer and a reopened vault.
#[tokio::test]
async fn allow_once_cannot_be_spent_after_bearer_renewal() {
    use crate::proxy_policy::{CREDENTIAL_TTL_SECS, HostApproval, HostDecisionStamp};

    let time = now().unwrap();
    let origin = "https://127.0.0.1:1";
    let destination = Destination {
        method: "GET".into(),
        url: format!("{origin}/"),
    };
    let scratch = tempfile::tempdir().unwrap();
    let directory = scratch.path().join("vault");
    let id = VaultId::generate().unwrap();
    let key = VaultKey::generate().unwrap();
    let vault = ProxyVault::new(directory.clone(), id.clone(), key.clone()).unwrap();
    let synthetic = zeroize::Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        VaultKey::generate().unwrap().as_bytes(),
    ));
    vault
        .add(
            "fixture",
            &key_policy("stored.example.com"),
            &synthetic,
            time,
        )
        .unwrap();
    let proxy = CredentialProxy::new(7, vault, scratch.path().join("audit.jsonl")).unwrap();
    let proof = RenewalKey::generate().unwrap();
    let caller = MeshPeer {
        node: 1,
        credential_proxy: false,
    };
    let approval_deadline = time + 2 * CREDENTIAL_TTL_SECS;
    let grant = Grant::from_approval(GrantScope {
        id: [3; 16],
        proxy_node: 7,
        account: Account {
            node: caller.node,
            uid: 4,
            name: "fixture".into(),
            node_name: "fixture-node".into(),
        },
        key_name: "fixture".into(),
        expires_at: None,
        renewal_verifier: proof.verifier(),
        host_approval: Some(HostApproval {
            origin: origin.into(),
            choice: HostChoice::Once,
        }),
        host_decision: Some(HostDecisionStamp {
            generation: 1,
            once_until: approval_deadline,
        }),
        proxy_identity: None,
        device_approval: None,
    })
    .unwrap();
    let first = proxy.authority.renew(&grant, caller, &proof, time).unwrap();
    let renewed_at = first.expires_at() + 1;
    let _ = proxy
        .execute(
            &grant,
            Use {
                caller,
                credential: &first,
                destination: &destination,
                body: Bytes::new(),
            },
        )
        .await;
    assert!(
        proxy
            .recent_uses()
            .unwrap()
            .iter()
            .any(|row| row.result == UseResult::HostAllowedOnce)
    );
    let renewed = proxy
        .authority
        .renew(&grant, caller, &proof, renewed_at)
        .unwrap();
    assert_eq!(
        proxy
            .authority
            .authorize(&grant, caller, &renewed, renewed_at),
        Ok("fixture")
    );
    drop(proxy);
    let reopened = ProxyVault::new(directory, id, key).unwrap();
    assert!(matches!(
        reopened.for_destination(
            "fixture",
            &destination,
            grant.once_approval(origin),
            renewed_at
        ),
        Err(VaultFailure::HostApprovalRequired)
    ));
}

/// The recent page reads the newest rows without parsing older entries.
#[test]
fn recent_audit_ignores_records_outside_the_recent_page() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("audit.jsonl");
    let audit = Audit::open(path.clone()).unwrap();
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    writeln!(file, "obsolete synthetic record").unwrap();
    for time in 0..100 {
        let row = AuditRow {
            request: [1; 16],
            uid: 2,
            account_name: "fixture".into(),
            node_name: "fixture-node".into(),
            node: 1,
            key_name: "fixture-key".into(),
            host: Some("api.example.com".into()),
            time,
            result: UseResult::Acknowledged,
        };
        serde_json::to_writer(&mut file, &row).unwrap();
        writeln!(file).unwrap();
    }
    drop(file);
    let rows = audit.recent().unwrap();
    assert_eq!(rows.len(), 100);
    assert_eq!(rows.first().map(|row| row.time), Some(0));
    assert_eq!(rows.last().map(|row| row.time), Some(99));
}

/// A new host waits for approval, and revocation blocks the same account.
#[tokio::test]
async fn admission_audits_refusals_with_only_configured_metadata() {
    let scratch = tempfile::tempdir().unwrap();
    let destination = Destination {
        method: "GET".into(),
        url: "https://api.example.com/status".into(),
    };
    let approved = Grant::from_approval(GrantScope {
        id: [2; 16],
        proxy_node: 7,
        account: Account {
            node: 1,
            uid: 4,
            name: "ci-bot".into(),
            node_name: "build-01".into(),
        },
        key_name: "release".into(),
        expires_at: None,
        renewal_verifier: RenewalKey::from_bytes([3; 32]).verifier(),
        host_approval: None,
        host_decision: None,
        proxy_identity: None,
        device_approval: None,
    })
    .unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    let value = VaultKey::generate().unwrap();
    let value = zeroize::Zeroizing::new(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        value.as_bytes(),
    ));
    vault
        .add("release", &key_policy("stored.example.com"), &value, 100)
        .unwrap();
    let proxy = CredentialProxy::new(7, vault, scratch.path().join("audit.jsonl")).unwrap();
    let caller = MeshPeer {
        node: 1,
        credential_proxy: false,
    };
    let credential = proxy
        .renew(&approved, caller, &RenewalKey::from_bytes([3; 32]))
        .unwrap();
    let request = Use {
        caller,
        credential: &credential,
        destination: &destination,
        body: Bytes::new(),
    };
    assert_eq!(
        proxy.execute(&approved, request).await.status(),
        StatusCode::PRECONDITION_REQUIRED
    );
    approved.revoke();
    let request = Use {
        caller,
        credential: &credential,
        destination: &destination,
        body: Bytes::new(),
    };
    assert_eq!(
        proxy.execute(&approved, request).await.status(),
        StatusCode::FORBIDDEN
    );
    let rows = proxy.recent_uses().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].result, UseResult::Started);
    assert_eq!(rows[1].result, UseResult::HostReviewRequired);
    assert_eq!(rows[2].result, UseResult::Refused);
    assert_eq!(rows[0].node, 1);
    assert_eq!(rows[0].key_name, "release");
    assert!(rows.iter().all(
        |row| row.host.as_deref() == Some("https://api.example.com:443")
            && row.account_name == "ci-bot"
            && row.node_name == "build-01"
    ));
}

/// The HTTPS service receives the key, while the caller receives an empty proxy response.
#[tokio::test]
async fn https_uses_the_vault_key_and_drops_echoes_from_the_response() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use http_body_util::BodyExt as _;
    use hyper::header::{AUTHORIZATION, LOCATION};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    let scratch = tempfile::tempdir().unwrap();
    let loopback = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = loopback.local_addr().unwrap();
    let destination = Destination {
        method: "POST".into(),
        url: format!("https://localhost:{}/status", address.port()),
    };
    let credential_to_inject = VaultKey::generate().unwrap();
    let value = Zeroizing::new(URL_SAFE_NO_PAD.encode(credential_to_inject.as_bytes()));
    let (acceptor, client) = tls_fixture();
    let (heard, confirmed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (socket, _) = loopback.accept().await.unwrap();
        let stream = acceptor.accept(socket).await.unwrap();
        let heard = Mutex::new(Some(heard));
        let serve =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let received = request.headers().get(AUTHORIZATION).unwrap().clone();
                let Some(heard) = heard.lock().unwrap().take() else {
                    unreachable!()
                };
                async move {
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(body, Bytes::from_static(b"fixture request"));
                    let _ = heard.send(Zeroizing::new(received.as_bytes().to_vec()));
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::FOUND)
                            .header(LOCATION, received.clone())
                            .body(http_body_util::Full::new(Bytes::copy_from_slice(
                                received.as_bytes(),
                            )))
                            .unwrap(),
                    )
                }
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), serve)
            .await;
    });
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate().unwrap(),
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    vault
        .add(
            "release",
            &key_policy(&format!("https://localhost:{}", address.port())),
            &value,
            now().unwrap(),
        )
        .unwrap();
    let program_key = RenewalKey::generate().unwrap();
    let grant = Grant::from_approval(GrantScope {
        id: [5; 16],
        proxy_node: 7,
        account: Account {
            node: 1,
            uid: 4,
            name: "ci-bot".into(),
            node_name: "build-01".into(),
        },
        key_name: "release".into(),
        expires_at: None,
        renewal_verifier: program_key.verifier(),
        host_approval: None,
        host_decision: None,
        proxy_identity: None,
        device_approval: None,
    })
    .unwrap();
    let mut proxy = CredentialProxy::new(7, vault, scratch.path().join("audit.jsonl")).unwrap();
    proxy.client = client;
    let caller = MeshPeer {
        node: 1,
        credential_proxy: false,
    };
    let credential = proxy.renew(&grant, caller, &program_key).unwrap();
    let response = proxy
        .execute(
            &grant,
            Use {
                caller,
                credential: &credential,
                destination: &destination,
                body: Bytes::from_static(b"fixture request"),
            },
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(response.headers().is_empty());
    assert!(hyper::body::Body::is_end_stream(response.body()));
    let found = tokio::time::timeout(Duration::from_secs(1), confirmed)
        .await
        .unwrap()
        .unwrap();
    assert!(
        found
            .strip_prefix(b"Bearer ")
            .is_some_and(|received| received == value.as_bytes())
    );
    let rows = proxy.recent_uses().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].result, UseResult::Started);
    assert_eq!(rows[1].result, UseResult::Failed);
    assert_eq!(rows[0].request, rows[1].request);
    assert_eq!(
        rows[0].host,
        Some(format!("https://localhost:{}", address.port()))
    );
    let data = std::fs::read_to_string(scratch.path().join("audit.jsonl")).unwrap();
    assert!(!data.contains(value.as_str()));
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
}

/// Trust a throwaway certificate for this fixture only.
fn tls_fixture() -> (tokio_rustls::TlsAcceptor, Client) {
    let key = crate::proxy_tls::new_key().unwrap();
    let cert = crate::proxy_tls::certificate(&key, "localhost").unwrap();
    let server = crate::proxy_tls::server(&key, &cert).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            cert.to_der().unwrap(),
        ))
        .unwrap();
    (
        server,
        Client {
            tls: crate::proxy_tls::upstream(roots).unwrap(),
        },
    )
}

/// Measure paired direct and proxied HTTPS calls against one loopback TLS origin.
#[tokio::test]
#[ignore = "latency measurement, run explicitly on the performance host"]
async fn request_latency_fixture() {
    use crate::proxy_vault::StoredKey;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use hyper_util::rt::TokioIo;
    use std::{convert::Infallible, time::Instant};
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    let scratch = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let destination = Destination {
        method: "POST".into(),
        url: format!("https://localhost:{}/request", address.port()),
    };
    let (acceptor, client) = tls_fixture();
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(socket).await.unwrap();
            let service = hyper::service::service_fn(|_request| async {
                let mut response = Response::new(Full::new(Bytes::new()));
                *response.status_mut() = StatusCode::NO_CONTENT;
                Ok::<_, Infallible>(response)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });
    let key = VaultKey::generate().unwrap();
    let value = Zeroizing::new(URL_SAFE_NO_PAD.encode(key.as_bytes()));
    let root = scratch.path().join("vaults");
    let vault_id = VaultId::generate().unwrap();
    let vault_key = VaultKey::generate().unwrap();
    let vault = ProxyVault::new(root.clone(), vault_id.clone(), vault_key.clone()).unwrap();
    vault
        .add(
            "latency",
            &key_policy(&format!("https://localhost:{}", address.port())),
            &value,
            now().unwrap(),
        )
        .unwrap();
    let enrollment = RenewalKey::generate().unwrap();
    let grant = Grant::from_approval(GrantScope {
        id: [3; 16],
        proxy_node: 7,
        account: Account {
            node: 1,
            uid: 4,
            name: "ci-bot".into(),
            node_name: "build-01".into(),
        },
        key_name: "latency".into(),
        expires_at: None,
        renewal_verifier: enrollment.verifier(),
        host_approval: None,
        host_decision: None,
        proxy_identity: None,
        device_approval: None,
    })
    .unwrap();
    let mut proxy = CredentialProxy::new(7, vault, scratch.path().join("audit.jsonl")).unwrap();
    proxy.client = client;
    let peer = MeshPeer {
        node: 1,
        credential_proxy: false,
    };
    let credential = proxy.renew(&grant, peer, &enrollment).unwrap();
    let endpoint = HttpsEndpoint::new(destination.clone()).unwrap();
    let mut direct = Vec::new();
    let mut proxied = Vec::new();
    let mut added = Vec::new();
    let mut added_reopening = Vec::new();
    let mut stages = [
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ];
    for sample in 0..45 {
        let start = Instant::now();
        let key = StoredKey {
            value: value.clone(),
            injection: Injection::Bearer,
            pass_response: true,
            applied: None,
        };
        let outcome = proxy
            .client
            .send(&endpoint, key, Bytes::new(), grant.revocations())
            .await;
        let base = start.elapsed().as_micros();
        assert_eq!(outcome.outcome, Outcome::Acknowledged);
        proxy
            .vault
            .set_active_keys(["latency".to_owned()].into())
            .unwrap();
        let start = Instant::now();
        let reply = proxy
            .execute(
                &grant,
                Use {
                    caller: peer,
                    credential: &credential,
                    destination: &destination,
                    body: Bytes::new(),
                },
            )
            .await;
        let with_proxy = start.elapsed().as_micros();
        assert_eq!(reply.status(), StatusCode::NO_CONTENT);
        let start = Instant::now();
        proxy
            .vault
            .set_active_keys(std::collections::BTreeSet::new())
            .unwrap();
        let reply = proxy
            .execute(
                &grant,
                Use {
                    caller: peer,
                    credential: &credential,
                    destination: &destination,
                    body: Bytes::new(),
                },
            )
            .await;
        assert_eq!(reply.status(), StatusCode::NO_CONTENT);
        let reopening = start.elapsed().as_micros();
        proxy
            .vault
            .set_active_keys(["latency".to_owned()].into())
            .unwrap();
        let _ = proxy
            .vault
            .for_destination("latency", &destination, None, now().unwrap())
            .unwrap();
        // Measure separate operations. The percentiles need not add up to total overhead.
        let start = Instant::now();
        let cold = ProxyVault::new(root.clone(), vault_id.clone(), vault_key.clone()).unwrap();
        let unsealed = cold
            .for_destination("latency", &destination, None, now().unwrap())
            .unwrap();
        let reopen = start.elapsed().as_micros();
        let start = Instant::now();
        let _ = proxy
            .vault
            .for_destination("latency", &destination, None, now().unwrap())
            .unwrap();
        let warm = start.elapsed().as_micros();
        let row = AuditRow {
            request: crate::os_random::array().unwrap(),
            uid: 4,
            account_name: "ci-bot".into(),
            node_name: "build-01".into(),
            node: 1,
            key_name: "latency".into(),
            host: endpoint.origin(),
            time: now().unwrap(),
            result: UseResult::Started,
        };
        let start = Instant::now();
        proxy.append(&row).await.unwrap();
        let audit = start.elapsed().as_micros();
        let socket = tokio::net::TcpStream::connect(address).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let start = Instant::now();
        let stream = proxy.client.tls.connect(name, socket).await.unwrap();
        let tls = start.elapsed().as_micros();
        drop(stream);
        let sample_body = Response::new(Full::new(Bytes::from(vec![b'.'; 4096])));
        let start = Instant::now();
        let filtered = Reply::from_upstream(sample_body, &unsealed).await;
        let filter = start.elapsed().as_micros();
        assert_eq!(filtered.outcome, Outcome::Acknowledged);
        let start = Instant::now();
        let _ = proxy.renew(&grant, peer, &enrollment).unwrap();
        let renewal = start.elapsed().as_micros();
        if sample >= 5 {
            added_reopening
                .push(i128::try_from(reopening).unwrap() - i128::try_from(base).unwrap());
            for (stage, value) in stages
                .iter_mut()
                .zip([reopen, warm, audit, tls, filter, renewal])
            {
                stage.push(value);
            }
            direct.push(i128::try_from(base).unwrap());
            proxied.push(i128::try_from(with_proxy).unwrap());
            added.push(i128::try_from(with_proxy).unwrap() - i128::try_from(base).unwrap());
        }
    }
    server.abort();
    let _ = server.await;
    for (name, mut samples) in [
        "vault_reopen",
        "vault_cached",
        "audit_write",
        "tls",
        "filter_4k",
        "renew_local",
    ]
    .into_iter()
    .zip(stages)
    {
        samples.sort_unstable();
        println!(
            "J1531_STAGE {name} samples=40 p50_us={} p95_us={}",
            samples[19], samples[37]
        );
    }
    for (name, mut samples) in [
        ("direct", direct),
        ("proxy", proxied),
        ("added_sealed", added),
        ("added_reopening", added_reopening),
    ] {
        samples.sort_unstable();
        println!(
            "J1531_LATENCY {name} samples=40 p50_us={} p95_us={}",
            samples[19], samples[37]
        );
    }
}

/// A cancelled request still leaves a terminal row after its admission row.
#[tokio::test]
async fn cancelled_use_records_a_terminal_result() {
    let scratch = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::open(scratch.path().join("audit.jsonl")).unwrap());
    let started = AuditRow {
        request: [7; 16],
        uid: 8,
        account_name: "ci-bot".into(),
        node_name: "fixture".into(),
        node: 1,
        key_name: "fixture".into(),
        host: Some("https://fixture.example:443".into()),
        time: now().unwrap(),
        result: UseResult::Started,
    };
    let use_guard = PendingUse::begin(Arc::clone(&audit), started)
        .await
        .unwrap();
    drop(use_guard);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let rows = audit.recent().unwrap();
            if rows.len() == 2 {
                assert_eq!(rows[0].result, UseResult::Started);
                assert_eq!(rows[1].result, UseResult::Failed);
                assert_eq!(rows[0].request, rows[1].request);
                break;
            }
            // sleep: poll for the detached audit write without blocking the test runtime.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

/// Build a synthetic row with a unique request ID and no request or reply data.
#[cfg(target_os = "linux")]
fn crash_row(id: u8, result: UseResult) -> AuditRow {
    AuditRow {
        request: [id; 16],
        uid: 4,
        account_name: "fixture".into(),
        node_name: "isolated".into(),
        node: 1,
        key_name: "fixture".into(),
        host: None,
        time: 1,
        result,
    }
}

/// Child-only crash fixture. The parent kills this process at each acknowledged phase.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_crash_child() {
    let Some(directory) = std::env::var_os("INFRATERNAL_AUDIT_CRASH_DIRECTORY") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    let path = directory.join("audit");
    let phase: u8 = std::env::var("INFRATERNAL_AUDIT_CRASH_PHASE")
        .unwrap()
        .parse()
        .unwrap();
    let mut audit = Audit::open(path.clone()).unwrap();
    let (hold_sync, sync_release) = std::sync::mpsc::channel::<()>();
    let sync_marker = directory.join("sync-in-progress");
    let worker_marker = sync_marker.clone();
    audit.sync = AuditSync::start(move || {
        std::fs::write(&worker_marker, [])?;
        sync_release.recv().map_err(io::Error::other)
    })
    .unwrap();
    let audit = Arc::new(audit);
    if phase > 0 {
        let pending = PendingUse::begin(Arc::clone(&audit), crash_row(2, UseResult::Started))
            .await
            .unwrap();
        if phase > 1 {
            std::fs::write(directory.join("effect"), b"once").unwrap();
        }
        if phase == 3 {
            // Model the prefix the kernel saw before an interrupted final write.
            let data = serde_json::to_vec(&crash_row(2, UseResult::Acknowledged)).unwrap();
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&data[..data.len() / 2]).unwrap();
        }
        if phase >= 4 {
            pending.finish(UseResult::Acknowledged).await.unwrap();
            if phase == 5 {
                std::fs::write(directory.join("reply"), b"done").unwrap();
            }
        } else {
            // Keep the request alive until SIGKILL so Drop cannot write a result.
            std::mem::forget(pending);
        }
    }
    if phase > 0 {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !sync_marker.exists() {
                // sleep: wait until the disk barrier has begun and is blocked.
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }
    std::fs::write(directory.join("at-phase"), []).unwrap();
    std::future::pending::<()>().await;
    drop(hold_sync);
}

/// Keep the complete prefix across SIGKILL and drop a torn final row without retrying the effect.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_recovers_after_proxy_death_at_each_phase() {
    use std::os::unix::process::ExitStatusExt as _;

    for phase in 0..=5 {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit");
        {
            let audit = Audit::open(path.clone()).unwrap();
            audit.record(&crash_row(1, UseResult::Started)).unwrap();
            audit
                .record(&crash_row(1, UseResult::Acknowledged))
                .unwrap();
        }
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "proxy_service::tests::audit_crash_child"])
            .env("INFRATERNAL_AUDIT_CRASH_DIRECTORY", directory.path())
            .env("INFRATERNAL_AUDIT_CRASH_PHASE", phase.to_string())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !directory.path().join("at-phase").exists() {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "fixture exited at phase {phase}"
                );
                // sleep: wait for the independent child to finish its selected phase.
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        child.kill().await.unwrap();
        let status = child.wait().await.unwrap();
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
        let audit = Audit::open(path.clone()).unwrap();
        assert!(
            std::fs::read(&path).unwrap().ends_with(b"\n"),
            "torn row remains after reopen at phase {phase}"
        );
        audit.record(&crash_row(3, UseResult::Started)).unwrap();
        let expected: Vec<_> = [
            Some(([1; 16], UseResult::Started)),
            Some(([1; 16], UseResult::Acknowledged)),
            (phase > 0).then_some(([2; 16], UseResult::Started)),
            (phase >= 4).then_some(([2; 16], UseResult::Acknowledged)),
            Some(([3; 16], UseResult::Started)),
        ]
        .into_iter()
        .flatten()
        .collect();
        let recovered: Vec<_> = audit
            .recent()
            .unwrap()
            .into_iter()
            .map(|row| (row.request, row.result))
            .collect();
        assert_eq!(recovered, expected, "phase {phase}");
        assert_eq!(directory.path().join("effect").exists(), phase > 1);
        assert_eq!(directory.path().join("reply").exists(), phase == 5);
    }
}

/// Dropping a final-row waiter leaves one row and does not block a second request.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_cancelled_final_waiter_keeps_both_results() {
    use std::{future::Future as _, task::Poll};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let audit = Arc::new(Audit::open(path.clone()).unwrap());
    let first = PendingUse::begin(Arc::clone(&audit), crash_row(1, UseResult::Started))
        .await
        .unwrap();
    let second = PendingUse::begin(Arc::clone(&audit), crash_row(2, UseResult::Started))
        .await
        .unwrap();
    let locked = Audit::lock_disk(&File::open(path).unwrap(), FlockArg::LockExclusive).unwrap();
    let mut cancelled = Box::pin(first.finish(UseResult::Acknowledged));
    std::future::poll_fn(|context| {
        assert!(cancelled.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(cancelled);
    drop(locked);
    second.finish(UseResult::Acknowledged).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let rows = audit.recent().unwrap();
            if rows.len() >= 4 {
                let mut rows: Vec<_> = rows
                    .into_iter()
                    .map(|row| (row.request, row.result))
                    .collect();
                let first = ([1; 16], UseResult::Acknowledged);
                let second = ([2; 16], UseResult::Acknowledged);
                assert_eq!(
                    rows.drain(..2).collect::<Vec<_>>(),
                    [([1; 16], UseResult::Started), ([2; 16], UseResult::Started)]
                );
                assert!(rows == [first, second] || rows == [second, first]);
                break;
            }
            // sleep: let the detached final append finish after its waiter was dropped.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

/// After a disk error, keep already written rows and refuse subsequent requests.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_sync_failure_stops_new_writes_without_discarding_rows() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let mut audit = Audit::open(path.clone()).unwrap();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    audit.sync = AuditSync::start(move || {
        wait.recv().map_err(io::Error::other)?;
        Err(io::Error::other("fixture disk error"))
    })
    .unwrap();
    audit.record(&crash_row(1, UseResult::Started)).unwrap();
    audit
        .record(&crash_row(1, UseResult::Acknowledged))
        .unwrap();
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while audit.sync.healthy().is_ok() {
            // sleep: wait for the background worker to publish the disk error.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(audit.record(&crash_row(2, UseResult::Started)).is_err());
    let reopened = Audit::open(path).unwrap();
    let recovered: Vec<_> = reopened
        .recent()
        .unwrap()
        .into_iter()
        .map(|row| (row.request, row.result))
        .collect();
    assert_eq!(
        recovered,
        [
            ([1; 16], UseResult::Started),
            ([1; 16], UseResult::Acknowledged)
        ]
    );
}
