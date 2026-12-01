//! Tests that refusals on the service entry point are audited and never dial upstream.

use super::*;
use crate::{VaultId, VaultKey, proxy_policy::Program};

/// Revoked or unreviewed work is refused before reading a vault or opening a socket.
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
        program: Program {
            node: 1,
            uid: [4; 16],
        },
        key_name: "release".into(),
        destinations: vec![destination.clone()],
        expires_at: None,
        renewal_verifier: RenewalKey::from_bytes([3; 32]).verifier(),
    })
    .unwrap();
    let vault = ProxyVault::new(
        scratch.path().join("vaults"),
        VaultId::generate(),
        VaultKey::generate(),
    );
    let proxy = CredentialProxy::new(7, vault, vec![], scratch.path().join("audit.jsonl")).unwrap();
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
        StatusCode::FORBIDDEN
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
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].result, UseResult::Refused);
    assert_eq!(rows[1].result, UseResult::Refused);
    assert_eq!(rows[0].node, 1);
    assert_eq!(rows[0].key_name, "release");
    assert!(rows.iter().all(|row| row.host.is_none()));
}

/// The HTTPS service receives the key, while the caller receives an empty proxy response.
#[tokio::test]
async fn https_uses_the_vault_key_and_drops_echoes_from_the_response() {
    use crate::proxy_vault::{Injection, KeyPolicy};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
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
    let credential_to_inject = VaultKey::generate();
    let value = Zeroizing::new(URL_SAFE_NO_PAD.encode(credential_to_inject.as_bytes()));
    let (acceptor, client) = tls_fixture();
    let (heard, confirmed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (socket, _) = loopback.accept().await.unwrap();
        let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
        let mut stream = tokio_openssl::SslStream::new(ssl, socket).unwrap();
        std::pin::Pin::new(&mut stream).accept().await.unwrap();
        let heard = Mutex::new(Some(heard));
        let serve =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let received = request.headers().get(AUTHORIZATION).unwrap().clone();
                let Some(heard) = heard.lock().unwrap().take() else {
                    unreachable!()
                };
                let _ = heard.send(Zeroizing::new(received.as_bytes().to_vec()));
                async move {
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
        VaultId::generate(),
        VaultKey::generate(),
    );
    vault
        .add(
            "release",
            &KeyPolicy {
                destinations: vec![destination.clone()],
                injection: Injection::Bearer,
            },
            &value,
            now().unwrap(),
        )
        .unwrap();
    let program_key = RenewalKey::generate();
    let grant = Grant::from_approval(GrantScope {
        id: [5; 16],
        proxy_node: 7,
        program: Program {
            node: 1,
            uid: [4; 16],
        },
        key_name: "release".into(),
        destinations: vec![destination.clone()],
        expires_at: None,
        renewal_verifier: program_key.verifier(),
    })
    .unwrap();
    let mut proxy = CredentialProxy::new(
        7,
        vault,
        vec![ReviewedEndpoint::new(destination.clone()).unwrap()],
        scratch.path().join("audit.jsonl"),
    )
    .unwrap();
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
                body: Bytes::new(),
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
    assert!(found.strip_prefix(b"Bearer ") == Some(value.as_bytes()));
    let rows = proxy.recent_uses().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].result, UseResult::Started);
    assert_eq!(rows[1].result, UseResult::Failed);
    assert_eq!(rows[0].request, rows[1].request);
    assert_eq!(rows[0].host.as_deref(), Some("localhost"));
    let data = std::fs::read_to_string(scratch.path().join("audit.jsonl")).unwrap();
    assert!(!data.contains(value.as_str()));
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
}

/// Trust a throwaway certificate for this fixture only.
fn tls_fixture() -> (openssl::ssl::SslAcceptor, Client) {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode},
        x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
    };
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate
        .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&certificate.x509v3_context(None, None))
        .unwrap();
    certificate.append_extension(san).unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    let certificate = certificate.build();
    let mut server = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    server.set_certificate(&certificate).unwrap();
    server.set_private_key(&key).unwrap();
    let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
    client.set_verify(SslVerifyMode::PEER);
    client.cert_store_mut().add_cert(certificate).unwrap();
    (server.build(), Client(client.build()))
}
