//! Exercises proxy requests, audit recovery, and loopback latency.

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
        url: format!("{origin}/").into(),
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
    let mut file = Vec::new();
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
    write_at_audit_end(&path, &file);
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
        renewal_verifier: RenewalKey::from_bytes(&[3; 32]).verifier(),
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
        .renew(&approved, caller, &RenewalKey::from_bytes(&[3; 32]))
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
        url: format!("https://localhost:{}/status", address.port()).into(),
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
        rows[0].host.as_deref(),
        Some(format!("https://localhost:{}", address.port()).as_str())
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
    let (server, certificate) = tls_origin();
    (server, origin_client(certificate))
}

/// Issue a loopback certificate that a separate proxy process can trust.
fn tls_origin() -> (
    tokio_rustls::TlsAcceptor,
    rustls::pki_types::CertificateDer<'static>,
) {
    let key = crate::proxy_tls::new_key().unwrap();
    let cert = crate::proxy_tls::certificate(&key, "localhost").unwrap();
    let server = crate::proxy_tls::server(&key, &cert).unwrap();
    (server, cert.to_der().unwrap().into())
}

/// Trust only the certificate of the disposable loopback origin.
fn origin_client(certificate: rustls::pki_types::CertificateDer<'static>) -> Client {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    Client {
        tls: crate::proxy_tls::upstream(roots).unwrap(),
    }
}

/// Serve TLS within the test runtime and optionally count completed origin requests.
fn serve_origin(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    requests: Option<Arc<std::sync::atomic::AtomicUsize>>,
) -> tokio::task::JoinHandle<()> {
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::Ordering;

    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (socket, _) = accepted.unwrap();
                    let acceptor = acceptor.clone();
                    let requests = requests.clone();
                    connections.spawn(async move {
                        let stream = acceptor.accept(socket).await.unwrap();
                        let service = hyper::service::service_fn(move |_| {
                            if let Some(requests) = &requests {
                                requests.fetch_add(1, Ordering::Relaxed);
                            }
                            async {
                                Ok::<_, std::convert::Infallible>(fixed_reply(StatusCode::NO_CONTENT))
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(false)
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
                finished = connections.join_next(), if !connections.is_empty() => {
                    finished.unwrap().unwrap();
                }
            }
        }
    })
}

/// The loopback origin and real proxy used for crash and latency tests.
struct RequestFixture {
    /// Upstream address for both direct and proxied calls.
    address: std::net::SocketAddr,
    /// Request destination allowed by the fixture policy.
    destination: Destination<'static>,
    /// Synthetic key also used for direct requests.
    value: zeroize::Zeroizing<String>,
    /// Vault directory for the cold-read measurement.
    root: PathBuf,
    /// Vault identity for reopening the fixture.
    vault_id: VaultId,
    /// Key for reopening the fixture.
    vault_key: VaultKey,
    /// Proxy service under test.
    proxy: CredentialProxy,
    /// Isolated approval for the caller.
    grant: Grant,
    /// The caller's renewal proof.
    enrollment: RenewalKey,
    /// The caller's verified mesh identity.
    peer: MeshPeer,
    /// Short-lived bearer for the fixture request.
    credential: Credential,
}

impl RequestFixture {
    /// Configure a proxy against a loopback origin that can outlive this process.
    fn open(
        directory: &std::path::Path,
        address: std::net::SocketAddr,
        client: Client,
        initialize: bool,
    ) -> Self {
        let destination = Destination {
            method: "POST".into(),
            url: format!("https://localhost:{}/request", address.port()).into(),
        };
        let value = zeroize::Zeroizing::new("synthetic-fixture-value".to_owned());
        let root = directory.join("vaults");
        let vault_id = VaultId::parse("vault_00000000000000000000000000000001").unwrap();
        let vault_key = VaultKey::from_bytes([12; 32]);
        let vault = ProxyVault::new(root.clone(), vault_id.clone(), vault_key.clone()).unwrap();
        if initialize {
            vault
                .add(
                    "latency",
                    &key_policy(&format!("https://localhost:{}", address.port())),
                    &value,
                    now().unwrap(),
                )
                .unwrap();
        }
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
        let mut proxy = CredentialProxy::new(7, vault, directory.join("audit")).unwrap();
        proxy.client = client;
        let peer = MeshPeer {
            node: 1,
            credential_proxy: false,
        };
        let credential = proxy.renew(&grant, peer, &enrollment).unwrap();
        Self {
            address,
            destination,
            value,
            root,
            vault_id,
            vault_key,
            proxy,
            grant,
            enrollment,
            peer,
            credential,
        }
    }
}

/// Measure paired direct and proxied HTTPS calls against one loopback TLS origin.
#[tokio::test]
#[ignore = "latency measurement, run explicitly on the performance host"]
async fn request_latency_fixture() {
    use crate::proxy_vault::StoredKey;
    use std::time::Instant;

    let scratch = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (acceptor, client) = tls_fixture();
    let server = serve_origin(listener, acceptor, None);
    let RequestFixture {
        address,
        destination,
        value,
        root,
        vault_id,
        vault_key,
        proxy,
        grant,
        enrollment,
        peer,
        credential,
    } = RequestFixture::open(scratch.path(), address, client, true);
    let endpoint = HttpsEndpoint::new(&destination).unwrap();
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
            host: Some(endpoint.origin()),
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
    let proxy = Arc::new(proxy);
    let proof = Arc::new((grant, credential));
    let destination = Arc::new(destination);
    let endpoint = Arc::new(endpoint);
    let value = Arc::new(value);
    for lanes in [1, 4, 16] {
        let mut direct = Vec::new();
        let mut proxied = Vec::new();
        let mut added = Vec::new();
        for wave in 0..45 {
            let (proxy, proof, destination, endpoint, value) =
                (&proxy, &proof, &destination, &endpoint, &value);
            let measure = |via_proxy: bool| async move {
                let mut calls = tokio::task::JoinSet::new();
                for lane in 0..lanes {
                    let proxy = Arc::clone(proxy);
                    let proof = Arc::clone(proof);
                    let destination = Arc::clone(destination);
                    let endpoint = Arc::clone(endpoint);
                    let value = Arc::clone(value);
                    calls.spawn(async move {
                        let (grant, credential) = &*proof;
                        let start = Instant::now();
                        if via_proxy {
                            let reply = proxy
                                .execute(
                                    grant,
                                    Use {
                                        caller: peer,
                                        credential,
                                        destination: &destination,
                                        body: Bytes::new(),
                                    },
                                )
                                .await;
                            assert_eq!(reply.status(), StatusCode::NO_CONTENT);
                        } else {
                            let reply = proxy
                                .client
                                .send(
                                    &endpoint,
                                    StoredKey {
                                        value: (*value).clone(),
                                        injection: Injection::Bearer,
                                        pass_response: true,
                                        applied: None,
                                    },
                                    Bytes::new(),
                                    grant.revocations(),
                                )
                                .await;
                            assert_eq!(reply.outcome, Outcome::Acknowledged);
                        }
                        (lane, i128::try_from(start.elapsed().as_micros()).unwrap())
                    });
                }
                let mut samples = vec![0; lanes];
                while let Some(sample) = calls.join_next().await {
                    let (lane, elapsed) = sample.unwrap();
                    samples[lane] = elapsed;
                }
                samples
            };
            // Alternate the order to balance origin and disk activity between the two waves.
            let (base, via_proxy) = if wave % 2 == 0 {
                (measure(false).await, measure(true).await)
            } else {
                let via_proxy = measure(true).await;
                (measure(false).await, via_proxy)
            };
            if wave >= 5 {
                added.extend(via_proxy.iter().zip(&base).map(|(via, base)| via - base));
                direct.extend(base);
                proxied.extend(via_proxy);
            }
        }
        for (name, mut samples) in [("direct", direct), ("proxy", proxied), ("added", added)] {
            samples.sort_unstable();
            let count = samples.len();
            println!(
                "J1531_WAVES lanes={lanes} path={name} samples={count} p50_us={} p95_us={}",
                samples[count / 2 - 1],
                samples[count * 95 / 100 - 1],
            );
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
    let use_guard = PendingUse::begin(Arc::clone(&audit), started, None)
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

/// Request boundaries where the test kills the isolated proxy process.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub(super) enum CrashPhase {
    /// The grant is accepted and no audit append has started.
    BeforeStarted,
    /// The Started row is complete and the proxy has yet to call the origin.
    Started,
    /// The origin has replied and the final row has yet to start.
    UpstreamReply,
    /// The kernel has accepted only the first bytes of the final row.
    TornFinal,
    /// The final row is complete and the proxy has yet to return.
    FinalRow,
    /// The proxy has returned the successful reply.
    Replied,
}

/// All crash positions in request order, shared by the test and its child.
#[cfg(target_os = "linux")]
const CRASH_PHASES: [CrashPhase; 6] = [
    CrashPhase::BeforeStarted,
    CrashPhase::Started,
    CrashPhase::UpstreamReply,
    CrashPhase::TornFinal,
    CrashPhase::FinalRow,
    CrashPhase::Replied,
];

/// How long [`audit_recovers_after_proxy_death_at_each_phase`] waits for its child process to
/// reach a phase, and for the restarted child to finish: a guard against a hang only, never a
/// speed limit (#1050).
///
/// Each wait is for a fresh run of this test binary: exec, runtime start, audit open, the TLS
/// origin call and the audit appends. On a loaded build host that took longer than the 5 s
/// these waits used to allow (TRAIN run 72032). A child that dies early still fails at once,
/// because the phase wait checks the child on every turn.
#[cfg(target_os = "linux")]
const AUDIT_CHILD_HANG: Duration = Duration::from_secs(300);

/// Signal that the selected point was reached, then wait for the parent's SIGKILL.
#[cfg(target_os = "linux")]
fn stop_at_checkpoint(directory: &std::path::Path) -> ! {
    std::fs::write(directory.join("at-phase"), []).unwrap();
    loop {
        std::thread::park();
    }
}

/// Drive a real proxy request up to the selected durable audit or network checkpoint.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_crash_child() {
    let Some(directory) = std::env::var_os("INFRATERNAL_AUDIT_CRASH_DIRECTORY") else {
        return;
    };
    let directory = PathBuf::from(directory);
    let phase = std::env::var("INFRATERNAL_AUDIT_CRASH_PHASE")
        .ok()
        .map(|index| CRASH_PHASES[index.parse::<usize>().unwrap()]);
    let address = std::env::var("INFRATERNAL_AUDIT_ORIGIN")
        .unwrap()
        .parse()
        .unwrap();
    let certificate = std::fs::read(directory.join("origin.der")).unwrap();
    let RequestFixture {
        mut proxy,
        grant,
        peer,
        credential,
        destination,
        ..
    } = RequestFixture::open(
        &directory,
        address,
        origin_client(certificate.into()),
        phase.is_some(),
    );
    let Some(phase) = phase else {
        assert!(audit_data(&directory.join("audit")).ends_with(b"\n"));
        assert!(!proxy.recent_uses().unwrap().is_empty());
        return;
    };
    let request = || Use {
        caller: peer,
        credential: &credential,
        destination: &destination,
        body: Bytes::new(),
    };
    // Leave a completed earlier request in the durable prefix.
    assert_eq!(
        proxy.execute(&grant, request()).await.status(),
        StatusCode::NO_CONTENT
    );
    let audit = Arc::clone(&proxy.audit);
    let checkpoint_directory = directory.clone();
    proxy.audit_checkpoint = Some(Box::new(move |reached| {
        let torn_final = phase == CrashPhase::TornFinal && reached == CrashPhase::UpstreamReply;
        if reached != phase && !torn_final {
            return;
        }
        if torn_final {
            // Model the bytes the kernel accepted during an interrupted final append.
            let mut row = audit.recent().unwrap().pop().unwrap();
            assert_eq!(row.result, UseResult::Started);
            row.result = UseResult::Acknowledged;
            let data = serde_json::to_vec(&row).unwrap();
            write_at_audit_end(&audit.path, &data[..data.len() / 2]);
        }
        stop_at_checkpoint(&checkpoint_directory);
    }));
    let reply = proxy.execute(&grant, request()).await;
    assert_eq!(phase, CrashPhase::Replied);
    assert_eq!(reply.status(), StatusCode::NO_CONTENT);
    std::fs::write(directory.join("reply"), []).unwrap();
    stop_at_checkpoint(&directory);
}

/// Keep the complete prefix across SIGKILL and drop a torn final row without retrying the effect.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_recovers_after_proxy_death_at_each_phase() {
    use std::{
        os::unix::process::ExitStatusExt as _,
        sync::atomic::{AtomicUsize, Ordering},
    };

    for (index, phase) in CRASH_PHASES.into_iter().enumerate() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit");
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (acceptor, certificate) = tls_origin();
        std::fs::write(directory.path().join("origin.der"), certificate.as_ref()).unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let origin = serve_origin(listener, acceptor, Some(Arc::clone(&requests)));
        {
            let audit = Audit::open(path.clone()).unwrap();
            audit.record(&crash_row(1, UseResult::Started)).unwrap();
            audit
                .record(&crash_row(1, UseResult::Acknowledged))
                .unwrap();
        }
        let mut proxy_process = tokio::process::Command::new(std::env::current_exe().unwrap());
        proxy_process
            .args(["--exact", "proxy_service::tests::audit_crash_child"])
            .env("INFRATERNAL_AUDIT_CRASH_DIRECTORY", directory.path())
            .env("INFRATERNAL_AUDIT_ORIGIN", address)
            .kill_on_drop(true);
        let mut child = proxy_process
            .env("INFRATERNAL_AUDIT_CRASH_PHASE", index.to_string())
            .spawn()
            .unwrap();
        tokio::time::timeout(AUDIT_CHILD_HANG, async {
            while !directory.path().join("at-phase").exists() {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "fixture exited at phase {phase:?}"
                );
                // sleep: wait for the independent child to finish its selected phase.
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the child never reached phase {phase:?}"));
        child.kill().await.unwrap();
        let status = child.wait().await.unwrap();
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
        let count = requests.load(Ordering::Relaxed);
        assert_eq!(
            count,
            if phase >= CrashPhase::UpstreamReply {
                2
            } else {
                1
            }
        );
        let restart = tokio::time::timeout(
            AUDIT_CHILD_HANG,
            proxy_process
                .env_remove("INFRATERNAL_AUDIT_CRASH_PHASE")
                .status(),
        )
        .await
        .unwrap_or_else(|_| panic!("the restarted proxy never finished at phase {phase:?}"))
        .unwrap();
        assert!(
            restart.success(),
            "proxy failed to restart at phase {phase:?}"
        );
        assert!(
            !origin.is_finished(),
            "origin stopped before the restart check at phase {phase:?}"
        );
        assert_eq!(
            requests.load(Ordering::Relaxed),
            count,
            "replayed at phase {phase:?}"
        );
        let recovered = read_audit(&path).unwrap();
        let mut results = vec![
            UseResult::Started,
            UseResult::Acknowledged,
            UseResult::Started,
            UseResult::Acknowledged,
        ];
        if phase >= CrashPhase::Started {
            results.push(UseResult::Started);
            if phase >= CrashPhase::FinalRow {
                results.push(UseResult::Acknowledged);
            }
        }
        assert_eq!(
            recovered.iter().map(|row| row.result).collect::<Vec<_>>(),
            results,
            "phase {phase:?}"
        );
        assert_eq!(recovered[0].request, [1; 16]);
        assert_eq!(recovered[1].request, [1; 16]);
        assert_eq!(recovered[2].request, recovered[3].request);
        if phase >= CrashPhase::Started {
            assert_ne!(recovered[2].request, recovered[4].request);
        }
        if phase >= CrashPhase::FinalRow {
            assert_eq!(recovered[4].request, recovered[5].request);
        }
        assert_eq!(
            directory.path().join("reply").exists(),
            phase == CrashPhase::Replied
        );
        origin.abort();
        assert!(origin.await.unwrap_err().is_cancelled());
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
    let first = PendingUse::begin(Arc::clone(&audit), crash_row(1, UseResult::Started), None)
        .await
        .unwrap();
    let second = PendingUse::begin(Arc::clone(&audit), crash_row(2, UseResult::Started), None)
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

/// An admitted request and its reply both wait for their own disk barrier.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_admission_and_reply_wait_for_disk() {
    let directory = tempfile::tempdir().unwrap();
    let mut audit = Audit::open(directory.path().join("audit")).unwrap();
    let (entered, mut syncs) = tokio::sync::mpsc::unbounded_channel();
    let (release, barrier) = std::sync::mpsc::channel::<()>();
    audit.sync = AuditSync::start(move || {
        entered.send(()).map_err(io::Error::other)?;
        barrier.recv().map_err(io::Error::other)
    })
    .unwrap();
    let audit = Arc::new(audit);
    let mut begin = Box::pin(PendingUse::begin(
        Arc::clone(&audit),
        crash_row(1, UseResult::Started),
        None,
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut begin)
            .await
            .is_err(),
        "admission completed before the disk barrier"
    );
    tokio::time::timeout(Duration::from_secs(2), syncs.recv())
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();
    let admitted = tokio::time::timeout(Duration::from_secs(2), begin)
        .await
        .unwrap()
        .unwrap();
    let mut finish = Box::pin(admitted.finish(UseResult::Acknowledged));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut finish)
            .await
            .is_err(),
        "reply completed before the final disk barrier"
    );
    tokio::time::timeout(Duration::from_secs(2), syncs.recv())
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), finish)
        .await
        .unwrap()
        .unwrap();
}

/// A warm request negotiates TLS during audit sync and waits before sending HTTP.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn proxy_prepares_tls_while_admission_sync_is_pending() {
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let directory = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tls, client) = tls_fixture();
    let mut fixture = RequestFixture::open(directory.path(), address, client, true);
    fixture
        .proxy
        .set_active_keys(std::iter::once(&fixture.grant))
        .unwrap();
    let endpoint = HttpsEndpoint::new(&fixture.destination).unwrap();
    let origin = endpoint.origin();
    let now = now().unwrap();
    drop(
        fixture
            .proxy
            .vault
            .for_origin_until("latency", &origin, None, now, i64::MAX)
            .unwrap(),
    );
    assert!(
        fixture
            .proxy
            .vault
            .confirms_cached_origin("latency", &origin, now)
    );

    let (entered, mut syncs) = tokio::sync::mpsc::unbounded_channel();
    let (release, barrier) = std::sync::mpsc::channel::<()>();
    Arc::get_mut(&mut fixture.proxy.audit).unwrap().sync = AuditSync::start(move || {
        entered.send(()).map_err(io::Error::other)?;
        barrier.recv().map_err(io::Error::other)
    })
    .unwrap();

    let (tls_ready, ready) = tokio::sync::oneshot::channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let origin_calls = Arc::clone(&calls);
    let origin_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let stream = tls.accept(socket).await.unwrap();
        tls_ready.send(()).unwrap();
        let handler = hyper::service::service_fn(|_| {
            origin_calls.fetch_add(1, Ordering::Relaxed);
            async { Ok::<_, std::convert::Infallible>(fixed_reply(StatusCode::NO_CONTENT)) }
        });
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(stream), handler)
            .await
            .unwrap();
    });

    let mut request = Box::pin(fixture.proxy.execute(
        &fixture.grant,
        Use {
            caller: fixture.peer,
            credential: &fixture.credential,
            destination: &fixture.destination,
            body: Bytes::new(),
        },
    ));
    let limit = Duration::from_secs(4);
    tokio::select! {
        reply = &mut request => panic!("reply before admission: {}", reply.status()),
        handshake = tokio::time::timeout(limit, ready) => handshake.unwrap().unwrap(),
    }
    tokio::time::timeout(limit, syncs.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    release.send(()).unwrap();
    tokio::select! {
        reply = &mut request => panic!("reply before the final barrier: {}", reply.status()),
        sync = tokio::time::timeout(limit, syncs.recv()) => { sync.unwrap().unwrap(); }
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    release.send(()).unwrap();
    let reply = tokio::time::timeout(limit, request).await.unwrap();
    assert_eq!(reply.status(), StatusCode::NO_CONTENT);
    tokio::time::timeout(limit, origin_task)
        .await
        .unwrap()
        .unwrap();
    fixture
        .proxy
        .vault
        .set_mode("latency", HostMode::DenyAll, now)
        .unwrap();
    assert!(
        !fixture
            .proxy
            .vault
            .confirms_cached_origin("latency", &origin, now)
    );
}

/// Appends during an active sync wait together for the next disk barrier.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_late_rows_share_the_next_barrier() {
    let directory = tempfile::tempdir().unwrap();
    let mut audit = Audit::open(directory.path().join("audit")).unwrap();
    let (entered, mut syncs) = tokio::sync::mpsc::unbounded_channel();
    let (release, barrier) = std::sync::mpsc::channel::<()>();
    audit.sync = AuditSync::start(move || {
        entered.send(()).map_err(io::Error::other)?;
        barrier.recv().map_err(io::Error::other)
    })
    .unwrap();
    let audit = Arc::new(audit);
    let append = |index| {
        let audit = Arc::clone(&audit);
        tokio::task::spawn_blocking(move || audit.record(&crash_row(index, UseResult::Started)))
    };
    let first = append(1);
    let limit = Duration::from_secs(2);
    tokio::time::timeout(limit, syncs.recv())
        .await
        .unwrap()
        .unwrap();
    let second = append(2);
    let third = append(3);
    tokio::time::timeout(limit, async {
        while audit.sync.state().written < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    release.send(()).unwrap();
    tokio::time::timeout(limit, first)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(limit, syncs.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(audit.sync.state().durable, 1);
    assert!(!second.is_finished());
    assert!(!third.is_finished());
    release.send(()).unwrap();
    for join in [second, third] {
        tokio::time::timeout(limit, join)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    assert_eq!(audit.sync.state().durable, 3);
}

/// A sync fault between admission and completion leaves both admitted outcomes in the log.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_sync_failure_finishes_admitted_uses_and_refuses_new_ones() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let mut audit = Audit::open(path.clone()).unwrap();
    let mut successful = 0;
    audit.sync = AuditSync::start(move || {
        // The two admissions complete before the final sync fails.
        if successful < 2 {
            successful += 1;
            Ok(())
        } else {
            Err(io::Error::other("fixture disk error"))
        }
    })
    .unwrap();
    let audit = Arc::new(audit);
    let first = PendingUse::begin(Arc::clone(&audit), crash_row(1, UseResult::Started), None)
        .await
        .unwrap();
    let second = PendingUse::begin(Arc::clone(&audit), crash_row(2, UseResult::Started), None)
        .await
        .unwrap();
    assert!(first.finish(UseResult::Acknowledged).await.is_err());
    assert!(
        PendingUse::begin(audit, crash_row(3, UseResult::Started), None)
            .await
            .is_err()
    );
    drop(second);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let rows = read_audit(&path).unwrap();
            if rows.len() >= 4 {
                assert_eq!(
                    rows.into_iter()
                        .map(|row| (row.request, row.result))
                        .collect::<Vec<_>>(),
                    [
                        ([1; 16], UseResult::Started),
                        ([2; 16], UseResult::Started),
                        ([1; 16], UseResult::Acknowledged),
                        ([2; 16], UseResult::Failed),
                    ]
                );
                break;
            }
            // sleep: let the cancelled request's detached append finish.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

/// Listing shares an existing reader lock and leaves a partial row for writer recovery.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn audit_list_shares_the_lock_without_repairing_the_tail() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    assert!(read_audit(&path).unwrap().is_empty());
    assert!(!path.exists());
    let audit = Audit::open(path.clone()).unwrap();
    audit.record(&crash_row(1, UseResult::Started)).unwrap();
    write_at_audit_end(&path, b"partial row");
    let lock = Audit::lock_disk(&File::open(&path).unwrap(), FlockArg::LockShared).unwrap();
    let listed = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || read_audit(&path)),
    )
    .await;
    drop(lock);
    let rows = listed.unwrap().unwrap().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, UseResult::Started);
    assert!(audit_data(&audit.path).ends_with(b"partial row"));

    let link = directory.path().join("symlink");
    std::os::unix::fs::symlink(&audit.path, &link).unwrap();
    assert!(read_audit(&link).is_err());
    let alias = directory.path().join("hard-link");
    std::fs::hard_link(&audit.path, alias).unwrap();
    assert!(read_audit(&audit.path).is_err());
}

/// Write bytes where the committed rows end, as an interrupted append would leave them.
fn write_at_audit_end(path: &std::path::Path, bytes: &[u8]) {
    use std::os::unix::fs::FileExt as _;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let end = Audit::data_end(&file).unwrap();
    file.write_all_at(bytes, end).unwrap();
}

/// Child of the SIGKILL loop below: record rows from four lanes and print each acknowledged ID.
#[cfg(target_os = "linux")]
#[test]
fn audit_kill_loop_child() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let Some(path) = std::env::var_os("INFRATERNAL_AUDIT_KILL_PATH") else {
        return;
    };
    let audit = Arc::new(Audit::open(path.into()).unwrap());
    let next = Arc::new(AtomicU32::new(0));
    let lanes: Vec<_> = (0..4)
        .map(|_| {
            let (audit, next) = (Arc::clone(&audit), Arc::clone(&next));
            std::thread::spawn(move || {
                loop {
                    let id = next.fetch_add(1, Ordering::SeqCst);
                    let mut row = crash_row(0, UseResult::Started);
                    row.request[..4].copy_from_slice(&id.to_be_bytes());
                    // Long text makes rows cross 4 KiB block edges, where a torn write could show.
                    row.account_name = "x".repeat(usize::try_from(id % 700).unwrap());
                    audit.record(&row).unwrap();
                    println!("ACK {id}");
                }
            })
        })
        .collect();
    // The lanes never finish: the parent ends this process with SIGKILL.
    drop(lanes);
    loop {
        std::thread::park();
    }
}

/// Parse every committed row of an audit file: it must hold only whole rows, then zero padding.
#[cfg(target_os = "linux")]
fn read_all_audit_rows(path: &std::path::Path) -> Vec<AuditRow> {
    let file = File::open(path).unwrap();
    let end = Audit::data_end(&file).unwrap();
    let mut data = vec![0_u8; usize::try_from(end).unwrap()];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut data, 0).unwrap();
    assert!(data.is_empty() || data.ends_with(b"\n"), "torn final row");
    data.split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("whole row"))
        .collect()
}

/// SIGKILL a proxy process while four lanes write. Every row it acknowledged must survive,
/// no row may be torn, and the reopened log must accept new rows.
#[cfg(target_os = "linux")]
#[test]
fn audit_kill9_mid_write_keeps_every_acknowledged_row() {
    use std::io::{BufRead as _, BufReader};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let mut kills = 0;
    for round in 0..8 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "proxy_service::tests::audit_kill_loop_child",
                "--nocapture",
            ])
            .env("INFRATERNAL_AUDIT_KILL_PATH", &path)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut acked = std::collections::BTreeSet::new();
        let lines = BufReader::new(child.stdout.take().unwrap());
        let wanted = 150 + round * 37;
        for line in lines.lines() {
            let line = line.unwrap();
            if let Some(id) = line.strip_prefix("ACK ") {
                acked.insert(id.parse::<u32>().unwrap());
                if acked.len() >= wanted {
                    break;
                }
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        kills += 1;
        // Child ids restart at zero each round, so check only this round's rows.
        let rows = read_all_audit_rows(&path);
        let round_rows: std::collections::BTreeSet<u32> = rows
            .iter()
            .rev()
            .take_while(|row| row.account_name != "reopen")
            .map(|row| u32::from_be_bytes(row.request[..4].try_into().unwrap()))
            .collect();
        for id in &acked {
            assert!(
                round_rows.contains(id),
                "acknowledged row {id} lost in round {round}"
            );
        }
        let audit = Audit::open(path.clone()).unwrap();
        let mut marker = crash_row(0, UseResult::Failed);
        marker.account_name = "reopen".into();
        audit.record(&marker).unwrap();
        assert_eq!(
            read_all_audit_rows(&path).last().unwrap().account_name,
            "reopen"
        );
    }
    assert_eq!(kills, 8);
}

/// The audit file bytes up to the end of data, without the zero padding.
/// Only the Linux-only audit tests read it.
#[cfg(target_os = "linux")]
fn audit_data(path: &std::path::Path) -> Vec<u8> {
    let mut data = std::fs::read(path).unwrap();
    let end = Audit::data_end(&File::open(path).unwrap()).unwrap();
    data.truncate(usize::try_from(end).unwrap());
    data
}

/// A row that was cut short by a power loss, followed by the zero padding, is skipped
/// by both readers: the app list (`recent`) and the CLI log (`read_audit`).
#[cfg(target_os = "linux")]
#[test]
fn audit_readers_skip_a_torn_row_that_ends_in_zeros() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let audit = Audit::open(path.clone()).unwrap();
    audit.record(&crash_row(1, UseResult::Started)).unwrap();
    audit
        .record(&crash_row(1, UseResult::Acknowledged))
        .unwrap();
    let whole = serde_json::to_vec(&crash_row(2, UseResult::Started)).unwrap();
    write_at_audit_end(&path, &whole[..whole.len() / 2]);
    for rows in [audit.recent().unwrap(), read_audit(&path).unwrap()] {
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].result, UseResult::Acknowledged);
    }
}

/// Sectors of an unacknowledged row can reach the disk out of order. Bytes after the first
/// zero are never read, even if they hold a newline that makes them look like a row.
#[cfg(target_os = "linux")]
#[test]
fn audit_readers_ignore_bytes_after_a_zero_hole() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let audit = Audit::open(path.clone()).unwrap();
    audit.record(&crash_row(1, UseResult::Started)).unwrap();
    let mut torn = serde_json::to_vec(&crash_row(2, UseResult::Started)).unwrap();
    let middle = torn.len() / 2;
    torn[middle] = 0;
    torn.push(b'\n');
    write_at_audit_end(&path, &torn);
    for rows in [audit.recent().unwrap(), read_audit(&path).unwrap()] {
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].request, [1; 16]);
    }
    // Reopening clears the leftovers, so a new row cannot join them.
    drop(audit);
    let audit = Audit::open(path.clone()).unwrap();
    audit.record(&crash_row(3, UseResult::Started)).unwrap();
    let rows = read_all_audit_rows(&path);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].request, [3; 16]);
    assert!(
        audit_data(&path).iter().all(|byte| *byte != 0),
        "no zero byte inside committed data"
    );
}

/// A damaged line before the zero padding is refused with an error and never shown as a row.
#[cfg(target_os = "linux")]
#[test]
fn audit_readers_refuse_a_damaged_row_cleanly() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let audit = Audit::open(path.clone()).unwrap();
    audit.record(&crash_row(1, UseResult::Started)).unwrap();
    write_at_audit_end(&path, b"{\"request\":[2,2,\"damaged\n");
    for result in [audit.recent(), read_audit(&path)] {
        // The JSON parser names the cut or invalid text; the point is an error, not a row.
        assert!(result.is_err(), "a damaged row is refused");
    }
}

/// Rows keep landing correctly across several growths of the zero padding, and the file
/// always ends with padding that is a whole number of chunks.
#[cfg(target_os = "linux")]
#[test]
fn audit_rows_survive_growth_of_the_padding() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let audit = Audit::open(path.clone()).unwrap();
    for id in 0..9000_u32 {
        let mut row = crash_row(0, UseResult::Started);
        row.request[..4].copy_from_slice(&id.to_be_bytes());
        audit.append(&row, true).unwrap();
    }
    let length = std::fs::metadata(&path).unwrap().len();
    assert!(length >= 2 * AUDIT_CHUNK_LEN as u64 && length.is_multiple_of(AUDIT_CHUNK_LEN as u64));
    let rows = read_all_audit_rows(&path);
    assert_eq!(rows.len(), 9000);
    assert_eq!(rows[8999].request[..4], 8999_u32.to_be_bytes());
    assert_eq!(audit.recent().unwrap().len(), 100);
}

/// Write bytes at an exact offset, as a disk that persisted only some sectors would.
#[cfg(target_os = "linux")]
fn write_audit_bytes_at(path: &std::path::Path, offset: u64, bytes: &[u8]) {
    use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
    // The audit file must be private, or `Audit::open` refuses it.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all_at(bytes, offset).unwrap();
}

/// A row with text of the given length, so a test can make it longer than leftovers.
#[cfg(target_os = "linux")]
fn long_row(id: u8, text: usize) -> AuditRow {
    let mut row = crash_row(id, UseResult::Started);
    row.account_name = "y".repeat(text);
    row
}

/// A hole that starts right after a newline leaves the later sectors of an unacknowledged
/// row behind. A longer new row must not run into them (J1953 finding 1).
#[cfg(target_os = "linux")]
#[test]
fn audit_reopen_clears_leftovers_after_a_hole_at_a_row_boundary() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    {
        let audit = Audit::open(path.clone()).unwrap();
        audit.record(&crash_row(1, UseResult::Started)).unwrap();
    }
    let end = Audit::data_end(&File::open(&path).unwrap()).unwrap();
    // 64 zero bytes, then the tail of a row that never parsed as a whole.
    let fragment = b"\"account_name\":\"fixture\",\"node\":1}\n";
    write_audit_bytes_at(&path, end + 64, fragment);
    let audit = Audit::open(path.clone()).unwrap();
    let longer = long_row(4, 400);
    audit.record(&longer).unwrap();
    let rows = read_all_audit_rows(&path);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].request, [4; 16]);
    assert!(audit_data(&path).iter().all(|byte| *byte != 0));
    assert_eq!(audit.recent().unwrap().len(), 2);
}

/// The same hole at offset 0, with leftovers longer than the new row.
#[cfg(target_os = "linux")]
#[test]
fn audit_reopen_clears_leftovers_after_a_hole_at_offset_zero() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let mut leftover = b"\"account_name\":\"".to_vec();
    leftover.extend(std::iter::repeat_n(b'z', 600));
    leftover.extend_from_slice(b"\"}\n");
    write_audit_bytes_at(&path, 48, &leftover);
    let audit = Audit::open(path.clone()).unwrap();
    audit.record(&crash_row(5, UseResult::Started)).unwrap();
    let rows = read_all_audit_rows(&path);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].request, [5; 16]);
    assert!(audit_data(&path).iter().all(|byte| *byte != 0));
}

/// A whole row after a hole may be an acknowledged row that damage moved. Reopening keeps
/// the file under a new name, starts a fresh one, and the listing says so.
#[cfg(target_os = "linux")]
#[test]
fn audit_reopen_sets_a_damaged_log_aside_instead_of_erasing_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    {
        let audit = Audit::open(path.clone()).unwrap();
        audit.record(&crash_row(1, UseResult::Started)).unwrap();
    }
    let end = Audit::data_end(&File::open(&path).unwrap()).unwrap();
    let mut whole = serde_json::to_vec(&crash_row(2, UseResult::Acknowledged)).unwrap();
    whole.push(b'\n');
    write_audit_bytes_at(&path, end + 32, &whole);
    let before = std::fs::read(&path).unwrap();
    let audit = Audit::open(path.clone()).unwrap();
    let kept: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("audit.jsonl.damaged-"))
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        std::fs::read(directory.path().join(&kept[0])).unwrap(),
        before
    );
    let rows = audit.recent().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, UseResult::LogSetAside);
    assert_eq!(rows[0].key_name, kept[0]);
    audit.record(&crash_row(3, UseResult::Started)).unwrap();
    assert_eq!(read_audit(&path).unwrap().len(), 2);
}

/// The set-aside file name uses a UTC stamp.
#[test]
fn utc_stamp_formats_known_instants() {
    assert_eq!(utc_stamp(0), "19700101T000000Z");
    assert_eq!(utc_stamp(1_000_000_000), "20010909T014640Z");
    assert_eq!(utc_stamp(1_709_164_799), "20240228T235959Z");
    assert_eq!(utc_stamp(1_709_164_800), "20240229T000000Z");
}

/// Time `Audit::open` on a 100 MiB log, with the file's pages dropped from the cache first
/// for the cold figure.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "latency measurement, run explicitly on the performance host"]
async fn audit_open_time_fixture() {
    use std::os::fd::AsFd as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit");
    let row = serde_json::to_vec(&long_row(1, 150)).unwrap();
    let mut data = Vec::new();
    while data.len() < 100 * 1024 * 1024 {
        data.extend_from_slice(&row);
        data.push(b'\n');
    }
    data.resize(data.len() + 1024 * 1024, 0);
    write_audit_bytes_at(&path, 0, &data);
    for pass in ["cold", "warm"] {
        let file = File::open(&path).unwrap();
        file.sync_all().unwrap();
        if pass == "cold" {
            nix::fcntl::posix_fadvise(
                file.as_fd(),
                0,
                0,
                nix::fcntl::PosixFadviseAdvice::POSIX_FADV_DONTNEED,
            )
            .unwrap();
        }
        let start = std::time::Instant::now();
        let audit = Audit::open(path.clone()).unwrap();
        println!("J1922_OPEN {pass} us={}", start.elapsed().as_micros());
        drop(audit);
    }
}

/// A kept log is never replaced, also when the same name is already taken (J1965 nit 1).
#[cfg(target_os = "linux")]
#[test]
fn set_aside_never_overwrites_an_earlier_kept_log() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    let first = directory.path().join("audit.jsonl.damaged-S");
    let second = directory.path().join("audit.jsonl.damaged-S-1");
    std::fs::write(&first, b"first kept").unwrap();
    std::fs::write(&second, b"second kept").unwrap();
    std::fs::write(&path, b"damaged now").unwrap();
    let name = Audit::set_aside_at(&path, "S").unwrap();
    assert_eq!(name, "audit.jsonl.damaged-S-2");
    assert_eq!(std::fs::read(&first).unwrap(), b"first kept");
    assert_eq!(std::fs::read(&second).unwrap(), b"second kept");
    assert_eq!(
        std::fs::read(directory.path().join(&name)).unwrap(),
        b"damaged now"
    );
    assert!(!path.exists());
}

/// A kept log that no row names, for example after a power loss before the first row of the
/// new log was durable, is named by a new row at open. Empty claimed names are skipped, and
/// a second open adds nothing (J1965 nit 2).
#[cfg(target_os = "linux")]
#[test]
fn open_reports_a_kept_log_that_no_row_names() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    {
        let audit = Audit::open(path.clone()).unwrap();
        audit.record(&crash_row(1, UseResult::Started)).unwrap();
    }
    std::fs::write(
        directory
            .path()
            .join("audit.jsonl.damaged-20260101T000000Z"),
        b"kept",
    )
    .unwrap();
    std::fs::write(
        directory
            .path()
            .join("audit.jsonl.damaged-20260101T000001Z"),
        b"",
    )
    .unwrap();
    let audit = Audit::open(path.clone()).unwrap();
    let rows = audit.recent().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].result, UseResult::LogSetAside);
    assert_eq!(rows[1].key_name, "audit.jsonl.damaged-20260101T000000Z");
    drop(audit);
    assert_eq!(Audit::open(path).unwrap().recent().unwrap().len(), 2);
}

/// A running proxy stops writing when the CLI sets its log aside, instead of filling the
/// kept file with rows nobody lists (J1965 nit 4).
#[cfg(target_os = "linux")]
#[test]
fn a_running_proxy_notices_that_its_log_was_set_aside() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    let running = Audit::open(path.clone()).unwrap();
    running.record(&crash_row(1, UseResult::Started)).unwrap();
    let kept = Audit::set_aside_at(&path, "T").unwrap();
    let before = std::fs::read(directory.path().join(&kept)).unwrap();
    let error = running
        .record(&crash_row(2, UseResult::Started))
        .unwrap_err();
    assert!(error.to_string().contains("replaced"));
    assert_eq!(std::fs::read(directory.path().join(&kept)).unwrap(), before);
}

/// A row above the size limit is refused, which keeps the unsynced-bytes bound true.
#[cfg(target_os = "linux")]
#[test]
fn an_oversized_audit_row_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    let audit = Audit::open(path.clone()).unwrap();
    let error = audit.record(&long_row(1, MAX_AUDIT_ROW_BYTES)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(audit.recent().unwrap().is_empty());
}
