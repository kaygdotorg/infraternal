//! Real TLS/QUIC actor admission and enrolled UID regression fixtures, #78.
use infraternal_agent::remote_native::NativeChannel;

use super::admission::OPEN_COUNT_MASK;
use super::*;
use crate::{ca::CertificateAuthority, enrollment::EnrollmentStore};
use infraternal_agent::{
    channel::Channel,
    remote_tls,
    transport::{Receive, Transmit},
};
use infraternal_protocol::Frame;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    x509::{
        X509NameBuilder, X509Req,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
    },
};
use std::sync::atomic::Ordering as AtomicOrdering;
use std::time::Duration;

/// A server identity, a host identity, the root and the CA material, for `localhost`.
pub(crate) fn identities() -> (Identity, Identity, X509, crate::ca::CaMaterial) {
    identities_for_name("localhost")
}

/// A CA source that is always unlocked.
struct RecoveryUnlock(crate::ca::CaMaterial);
impl crate::ca_memory::AdministratorCaUnlock for RecoveryUnlock {
    fn unlock(&self) -> Result<crate::ca::CaMaterial, crate::ca::CaError> {
        Ok(self.0.clone())
    }
}

/// Keeps the certificate the agent would publish, so the test can inspect it.
#[derive(Default)]
struct RecoveryPublisher(std::sync::Mutex<Option<X509>>);
impl infraternal_agent::remote_renewal::CertificatePublisher for RecoveryPublisher {
    fn publish(&self, certificate: &X509) -> std::io::Result<()> {
        *self.0.lock().map_err(|_| io::ErrorKind::Other)? = Some(certificate.clone());
        Ok(())
    }
}

/// Write one length-prefixed recovery request frame.
async fn write_recovery_request(
    channel: &impl Channel,
    request: &infraternal_plugin_remote::remote_recovery::RecoveryRequest,
) {
    let payload = serde_json::to_vec(request).unwrap();
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(&payload);
    channel.write(&frame).await.unwrap();
}

/// The same identities for a server named `server_dns`.
fn identities_for_name(server_dns: &str) -> (Identity, Identity, X509, crate::ca::CaMaterial) {
    let key = PKey::generate_ed25519().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "runtime test CA").unwrap();
    let name = name.build();
    let mut issuer = X509::builder().unwrap();
    issuer.set_version(2).unwrap();
    issuer
        .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    issuer.set_subject_name(&name).unwrap();
    issuer.set_issuer_name(&name).unwrap();
    issuer.set_pubkey(&key).unwrap();
    issuer
        .set_not_before(&Asn1Time::from_unix(1_700_000_000).unwrap())
        .unwrap();
    issuer
        .set_not_after(&Asn1Time::from_unix(2_000_000_000).unwrap())
        .unwrap();
    issuer
        .append_extension(
            BasicConstraints::new()
                .critical()
                .ca()
                .pathlen(0)
                .build()
                .unwrap(),
        )
        .unwrap();
    issuer
        .append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
        .unwrap();
    issuer.sign(&key, MessageDigest::null()).unwrap();
    let root = issuer.build();
    // This TLS test profile rejects Ed25519 leaves during signature negotiation.
    // Browser-facing TLS remains independently configured by the server owner;
    // this fixture uses its existing P-256 support, with the Ed25519 CA/host unchanged.
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
    let server_key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut server = X509::builder().unwrap();
    server.set_version(2).unwrap();
    server
        .set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    let mut server_name = X509NameBuilder::new().unwrap();
    server_name.append_entry_by_text("CN", server_dns).unwrap();
    server.set_subject_name(&server_name.build()).unwrap();
    server.set_issuer_name(&name).unwrap();
    server.set_pubkey(&server_key).unwrap();
    server
        .set_not_before(&Asn1Time::from_unix(1_700_000_000).unwrap())
        .unwrap();
    server
        .set_not_after(&Asn1Time::from_unix(2_000_000_000).unwrap())
        .unwrap();
    server
        .append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    server
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    server
        .append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
        .unwrap();
    server
        .append_extension(
            SubjectAlternativeName::new()
                .dns(server_dns)
                .ip("10.69.69.125")
                .build(&server.x509v3_context(Some(&root), None))
                .unwrap(),
        )
        .unwrap();
    server.sign(&key, MessageDigest::null()).unwrap();
    let host_key = PKey::generate_ed25519().unwrap();
    let mut csr = X509Req::builder().unwrap();
    csr.set_subject_name(&X509NameBuilder::new().unwrap().build())
        .unwrap();
    csr.set_pubkey(&host_key).unwrap();
    csr.sign(&host_key, MessageDigest::null()).unwrap();
    let csr = crate::csr::ValidatedCsr::parse(&csr.build().to_der().unwrap()).unwrap();
    let material = crate::ca::CaMaterial::new(key, root.clone());
    let authority = crate::ca::CertificateAuthority::from_material(material.clone()).unwrap();
    let host = authority
        .sign_host(Uuid::from_u128(42), &csr, now().unwrap())
        .unwrap();
    (
        Identity {
            certificate: server.build(),
            key: server_key,
        },
        Identity {
            certificate: X509::from_der(&host.der).unwrap(),
            key: host_key,
        },
        root,
        material,
    )
}

/// Inputs shared by the real-TLS recovery exchange and replay checks.
struct RecoveryTlsFixture {
    address: std::net::SocketAddr,
    host: Uuid,
    root: X509,
    expired: Identity,
    csr_der: Vec<u8>,
    pool: sqlx::SqlitePool,
    /// The listener refuses recovery while its sampled wall clock is stale.
    clock: std::sync::Arc<crate::clock_health::ClockHealth>,
}

/// Wait until the listener's sampler has three stable clock observations again.
async fn wait_for_healthy_clock(clock: &crate::clock_health::ClockHealth) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while !clock.is_healthy() {
            // sleep: poll the clock sampler's real health state while leaving it time to observe.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("server clock did not become healthy");
}

/// Issue a host identity that has already expired, and return it with its key.
async fn expired_identity(
    pool: &sqlx::SqlitePool,
    host: Uuid,
    material: crate::ca::CaMaterial,
    now: i64,
) -> (Identity, Vec<u8>) {
    let key = PKey::generate_ed25519().unwrap();
    let mut request = X509Req::builder().unwrap();
    request
        .set_subject_name(&X509NameBuilder::new().unwrap().build())
        .unwrap();
    request.set_pubkey(&key).unwrap();
    request.sign(&key, MessageDigest::null()).unwrap();
    let csr_der = request.build().to_der().unwrap();
    let csr = crate::csr::ValidatedCsr::parse(&csr_der).unwrap();
    let previous = CertificateAuthority::from_material(material)
        .unwrap()
        .sign_host(host, &csr, now - 604_860)
        .unwrap();
    sqlx::query("DELETE FROM remote_certificates WHERE host_id=?")
        .bind(host.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?1,?2,?3,?4,?5,?6,(SELECT execution_uid FROM remote_hosts WHERE id=?2))")
        .bind(previous.record.fingerprint.as_slice())
        .bind(host.as_bytes().as_slice())
        .bind(previous.record.issuer_fingerprint.as_slice())
        .bind(previous.record.public_key.as_bytes())
        .bind(previous.record.not_before)
        .bind(previous.record.not_after)
        .execute(pool)
        .await
        .unwrap();
    (
        Identity {
            certificate: X509::from_der(&previous.der).unwrap(),
            key,
        },
        csr_der,
    )
}

/// A challenge request signed by the expired identity's key.
fn recovery_challenge_request(
    fixture: &RecoveryTlsFixture,
) -> infraternal_plugin_remote::remote_recovery::RecoveryRequest {
    let predecessor: [u8; 32] = fixture
        .expired
        .certificate
        .digest(MessageDigest::sha256())
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let digest = infraternal_plugin_remote::remote_recovery::csr_digest(&fixture.csr_der);
    let request_id =
        infraternal_plugin_remote::remote_recovery::request_id(fixture.host, &predecessor, &digest);
    let message = infraternal_plugin_remote::remote_recovery::challenge_message(
        fixture.host,
        &predecessor,
        &request_id,
        &digest,
    );
    let request_signature = openssl::sign::Signer::new_without_digest(&fixture.expired.key)
        .unwrap()
        .sign_oneshot_to_vec(&message)
        .unwrap();
    infraternal_plugin_remote::remote_recovery::RecoveryRequest::Challenge {
        host_id: fixture.host,
        predecessor_fingerprint: predecessor,
        request_id,
        csr_digest: digest,
        request_signature,
    }
}

/// Recover over the real TLS listener with the registered key, and return the new certificate.
async fn recover_over_tls_with_registered_key(fixture: &RecoveryTlsFixture) -> X509 {
    wait_for_healthy_clock(&fixture.clock).await;
    let recovery_tls =
        remote_tls::recovery_client_config(std::slice::from_ref(&fixture.root)).unwrap();
    let recovery = remote_tls::dial_recovery(fixture.address, "localhost", &recovery_tls)
        .await
        .unwrap();
    let challenge_request = recovery_challenge_request(fixture);
    wait_for_healthy_clock(&fixture.clock).await;
    write_recovery_request(&recovery.channel, &challenge_request).await;
    let response = infraternal_plugin_remote::remote_recovery::read_response(&recovery.channel)
        .await
        .unwrap();
    let infraternal_plugin_remote::remote_recovery::RecoveryResponse::Challenge {
        challenge, ..
    } = response
    else {
        panic!("eligible host did not receive a proof challenge");
    };
    wait_for_healthy_clock(&fixture.clock).await;
    let infraternal_plugin_remote::remote_recovery::RecoveryRequest::Challenge {
        predecessor_fingerprint,
        request_id,
        ..
    } = challenge_request
    else {
        unreachable!();
    };
    let proof = infraternal_plugin_remote::remote_recovery::RecoveryRequest::Prove {
        host_id: fixture.host,
        predecessor_fingerprint,
        request_id,
        challenge,
        csr_der: fixture.csr_der.clone(),
        signature: vec![0; 64],
    };
    write_recovery_request(&recovery.channel, &proof).await;
    assert!(matches!(
        infraternal_plugin_remote::remote_recovery::read_response(&recovery.channel)
            .await
            .unwrap(),
        infraternal_plugin_remote::remote_recovery::RecoveryResponse::Denied
    ));

    let publisher = std::sync::Arc::new(RecoveryPublisher::default());
    let renewal = infraternal_agent::remote_renewal::RenewalIdentity::new(
        &fixture.expired,
        std::slice::from_ref(&fixture.root),
        publisher.clone(),
    );
    renewal.recover(fixture.address, "localhost").await.unwrap();
    let recovered = renewal.current().unwrap();
    assert!(recovered.key.public_eq(&fixture.expired.key));
    let saved_certificate = publisher.0.lock().unwrap().clone().unwrap();
    assert_eq!(
        saved_certificate.to_der().unwrap(),
        recovered.certificate.to_der().unwrap()
    );
    assert!(recovered.certificate.not_after() > fixture.expired.certificate.not_after());
    recovered.certificate
}

/// Repeating a completed recovery returns the same certificate and never a second one.
async fn verify_completed_recovery_retries(fixture: &RecoveryTlsFixture, recovered: &X509) {
    wait_for_healthy_clock(&fixture.clock).await;
    let challenge_request = recovery_challenge_request(fixture);
    let recovery_tls =
        remote_tls::recovery_client_config(std::slice::from_ref(&fixture.root)).unwrap();
    // A duplicate start request is not proof of the old key. Even after a
    // completed issuance, the cached leaf stays behind the signed challenge.
    let retry = remote_tls::dial_recovery(fixture.address, "localhost", &recovery_tls)
        .await
        .unwrap();
    wait_for_healthy_clock(&fixture.clock).await;
    write_recovery_request(&retry.channel, &challenge_request).await;
    let response = infraternal_plugin_remote::remote_recovery::read_response(&retry.channel)
        .await
        .unwrap();
    let response_kind = match &response {
        infraternal_plugin_remote::remote_recovery::RecoveryResponse::Challenge { .. } => {
            "challenge"
        }
        infraternal_plugin_remote::remote_recovery::RecoveryResponse::Certificate { .. } => {
            "certificate"
        }
        infraternal_plugin_remote::remote_recovery::RecoveryResponse::Retired => "retired",
        infraternal_plugin_remote::remote_recovery::RecoveryResponse::Denied => "denied",
    };
    assert!(
        matches!(
            response,
            infraternal_plugin_remote::remote_recovery::RecoveryResponse::Challenge { .. }
        ),
        "a recovery start must not disclose an issued leaf without proof of possession; response={response_kind}, clock_healthy={}",
        fixture.clock.is_healthy()
    );

    let infraternal_plugin_remote::remote_recovery::RecoveryRequest::Challenge {
        predecessor_fingerprint,
        request_id,
        ..
    } = challenge_request
    else {
        unreachable!();
    };
    let altered_replay = infraternal_plugin_remote::remote_recovery::RecoveryRequest::Prove {
        host_id: fixture.host,
        predecessor_fingerprint,
        request_id,
        challenge: [9; 32],
        csr_der: fixture.csr_der.clone(),
        signature: vec![0; 64],
    };
    let recovery = remote_tls::dial_recovery(fixture.address, "localhost", &recovery_tls)
        .await
        .unwrap();
    write_recovery_request(&recovery.channel, &altered_replay).await;
    assert!(matches!(
        infraternal_plugin_remote::remote_recovery::read_response(&recovery.channel)
            .await
            .unwrap(),
        infraternal_plugin_remote::remote_recovery::RecoveryResponse::Denied
    ));

    let repeated = infraternal_plugin_remote::remote_recovery::exchange(
        fixture.address,
        "localhost",
        &fixture.expired,
        std::slice::from_ref(&fixture.root),
        &infraternal_agent::server_leaf_floor::ServerLeafFloor::default(),
    )
    .await
    .unwrap();
    assert_eq!(repeated.to_der().unwrap(), recovered.to_der().unwrap());
    let certificates: i64 =
        sqlx::query_scalar("SELECT count(*) FROM remote_certificates WHERE host_id=?")
            .bind(fixture.host.as_bytes().as_slice())
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
    assert_eq!(certificates, 2);
    sqlx::query("UPDATE remote_hosts SET revoked_at=? WHERE id=?")
        .bind(now().unwrap() + 10)
        .bind(fixture.host.as_bytes().as_slice())
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(
        infraternal_plugin_remote::remote_recovery::exchange(
            fixture.address,
            "localhost",
            &fixture.expired,
            std::slice::from_ref(&fixture.root),
            &infraternal_agent::server_leaf_floor::ServerLeafFloor::default(),
        )
        .await
        .is_err(),
        "a cached recovery result cannot restore a revoked host"
    );
}

/// A real TCP/TLS exchange proves expired leaves cannot enter host control and
/// can recover only over the server-authenticated, proof-bound ALPN (#285).
#[tokio::test]
async fn expired_host_leaf_is_rejected_by_mtls_and_recovers_with_registered_key_proof() {
    let (server, _, root, material) = identities();
    let signer = std::sync::Arc::new(crate::ca_memory::MemoryCaSource::cold_start(root.clone()));
    signer
        .unlock_from(&RecoveryUnlock(material.clone()))
        .unwrap();
    let source: std::sync::Arc<dyn crate::ca::CaKeySource> = signer;
    let source_for_hosts = source.clone();
    let (_store, pool, host) = crate::enrollment::authority::tests::enrolled().await;
    let current_time = now().unwrap();
    let (expired, csr_der) = expired_identity(&pool, host, material, current_time).await;
    let clock = std::sync::Arc::new(crate::clock_health::ClockHealth::default());
    clock.start_monitor();
    wait_for_healthy_clock(&clock).await;
    let hosts = RemoteHosts::from_source(Some(source_for_hosts));
    let listeners = RemoteListeners::start_with_recovery(
        "127.0.0.1:0".parse().unwrap(),
        &server,
        std::slice::from_ref(&root),
        EnrollmentStore::new(pool.clone()),
        hosts.clone(),
        source,
        clock.clone(),
        None,
    )
    .await
    .unwrap();
    let fixture = RecoveryTlsFixture {
        address: listeners.local_addr().unwrap(),
        host,
        root,
        expired,
        csr_der,
        pool,
        clock,
    };

    let ordinary =
        remote_tls::client_config(&fixture.expired, std::slice::from_ref(&fixture.root)).unwrap();
    if let Ok(connection) = remote_tls::dial(fixture.address, "localhost", &ordinary).await {
        let mut byte = [0];
        let result =
            tokio::time::timeout(Duration::from_secs(1), connection.channel.read(&mut byte)).await;
        assert!(matches!(result, Ok(Err(_) | Ok(0))));
    }
    assert!(!hosts.online(host).await);

    let recovered = recover_over_tls_with_registered_key(&fixture).await;
    verify_completed_recovery_retries(&fixture, &recovered).await;
}

/// Serve the fixture's terminal-open exchange and return the negotiated capabilities
/// and decoder, which may already hold bytes of the next control frame.
async fn respond(channel: &impl Channel) -> (u64, Receive) {
    let mut receive = Receive::default();
    let hello = Frame::Hello {
        version: 1,
        caps: remote_quic::REMOTE_WRITER_BINDING,
        client_info: "test",
    };
    Transmit::default().send(channel, 0, &hello).await.unwrap();
    let Frame::Hello {
        version: 1, caps, ..
    } = receive.next(channel).await.unwrap().frame
    else {
        panic!("expected hello")
    };
    let request = receive.next(channel).await.unwrap();
    let Frame::Call {
        call_id,
        action_id,
        input_json,
    } = request.frame
    else {
        panic!("expected open")
    };
    assert_eq!(action_id, "terminal.open");
    let input: serde_json::Value = serde_json::from_slice(input_json).unwrap();
    assert_eq!(input["uid"], 1002);
    let json = serde_json::json!({"session_id":Uuid::from_u128(7)}).to_string();
    Transmit::default()
        .send(
            channel,
            0,
            &Frame::Result {
                call_id,
                ok: true,
                json: json.as_bytes(),
            },
        )
        .await
        .unwrap();
    (caps, receive)
}

/// Keep the TLS host connected until the actor receives the enrolled UID's open reply.
#[tokio::test]
async fn tcp_actor_uses_enrolled_uid_and_replays_admission_hello() {
    let (server, host, root, _) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_config = remote_tls::client_config(&host, std::slice::from_ref(&root)).unwrap();
    let server_config = remote_tls::server_config(&server, &[root]).unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let client = remote_tls::dial(address, "localhost", &client_config)
            .await
            .unwrap();
        let (_, mut receive) = respond(&client.channel).await;
        let mut transmit = Transmit::default();
        while let Ok(decoded) = receive.next(&client.channel).await {
            if let Frame::Ping { nonce, sent_us } = decoded.frame {
                transmit
                    .send(&client.channel, 0, &Frame::Pong { nonce, sent_us })
                    .await
                    .unwrap();
            }
        }
    });
    let connection = remote_tls::accept(listener.accept().await.unwrap().0, &server_config)
        .await
        .unwrap();
    let link = RemoteLink::tcp(connection.channel).await.unwrap();
    let (actor, accepts) = EmbeddedAgent::remote(1002);
    accepts.send(link).await.unwrap();
    let id = tokio::time::timeout(
        Duration::from_secs(2),
        actor.open(crate::embedded::TerminalSize {
            cols: 80,
            rows: 24,
            px_w: 0,
            px_h: 0,
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(id, *Uuid::from_u128(7).as_bytes());
    // Dropping the peer before the actor reads the result can reset the link
    // with the reply still in flight, particularly if a probe is unread.
    peer.abort();
    if let Err(error) = peer.await {
        assert!(error.is_cancelled(), "TLS open fixture failed: {error}");
    }
}

/// Check that a native writer keeps both durable offsets across the QUIC attach.
#[tokio::test]
async fn quic_actor_binds_durable_writer_and_recovery_offsets() {
    use infraternal_agent::remote_native::NativeChannel;
    let (server, host, root, _) = identities();
    let listener = quinn::Endpoint::server(
        remote_quic::server_config(&server, std::slice::from_ref(&root)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(remote_quic::client_config(&host, &[root]).unwrap());
    let address = listener.local_addr().unwrap();
    let (done, keep_open) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let connection = endpoint
            .connect(address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (send, receive) = connection.open_bi().await.unwrap();
        let control = NativeChannel::control(send, receive).unwrap();
        let (caps, _) = respond(&control).await;
        let binding = remote_quic::negotiate_binding(
            &connection,
            &Frame::Hello {
                version: 1,
                caps,
                client_info: "test",
            },
        )
        .unwrap();
        let bound = remote_quic::accept_bound(&binding).await.unwrap();
        assert_eq!(bound.writer_id, 42);
        assert_ne!(u64::from(bound.writer_id), u64::from(bound.send.id()));
        let terminal = NativeChannel::terminal(bound).unwrap();
        let mut receive = Receive::default();
        assert!(matches!(
            receive.next(&terminal).await.unwrap().frame,
            Frame::AttachTerm {
                last_out_seq: 1234,
                last_in_seq: 5678,
                ..
            }
        ));
        let _ = keep_open.await;
    });
    let connection = listener.accept().await.unwrap().await.unwrap();
    let link = RemoteLink::quic(connection).await.unwrap();
    let (actor, accepts) = EmbeddedAgent::remote(1002);
    accepts.send(link).await.unwrap();
    let id = tokio::time::timeout(
        Duration::from_secs(2),
        actor.open(crate::embedded::TerminalSize {
            cols: 80,
            rows: 24,
            px_w: 0,
            px_h: 0,
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let attachment = tokio::time::timeout(Duration::from_secs(2), actor.attach(id, 1234, 5678, 42))
        .await
        .unwrap()
        .unwrap();
    drop(attachment);
    let _ = done.send(());
    tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
}

/// Shared memory-only fixture signer; not a production unlock adapter.
pub(crate) fn server_material() -> (Identity, crate::ca::CaMaterial) {
    let (server, _, _, material) = identities();
    (server, material)
}

/// Replacing terminals on a link at the per-host stream bound (D214, #562).
#[path = "remote_attach_bound_tests.rs"]
mod attach_bound;

#[path = "remote_revocation_tests.rs"]
pub(crate) mod revocation;

#[path = "remote_review_tests.rs"]
mod independent_review;

/// An ephemeral pair whose first UDP bind collides moves to a new port and
/// releases the TCP reservation it gave up.
///
/// The fixture makes the collision by holding UDP on the first reserved port.
/// Another socket on the host may already hold it (#798); that is the same
/// collision, so the fixture keeps going without its own socket. For the
/// same reason a later candidate may collide too, so the pair may need more
/// than two attempts.
#[tokio::test]
async fn ephemeral_listener_pair_retries_real_udp_collision_without_leaking_tcp() {
    let (server, _, root, _) = identities();
    let config = remote_quic::server_config(&server, &[root]).unwrap();
    let mut collision = None;
    let mut failed = None;
    let mut attempts = 0;
    let (endpoint, tcp, _bindings) =
        reserve_transports("127.0.0.1:0".parse().unwrap(), &config, |address| {
            attempts += 1;
            if attempts == 1 {
                failed = Some(address);
                match std::net::UdpSocket::bind(address) {
                    Ok(socket) => collision = Some(socket),
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        attempts >= 2,
        "the first candidate's UDP collision was not retried"
    );
    assert_eq!(endpoint.local_addr().unwrap(), tcp.local_addr().unwrap());
    let failed = failed.unwrap();
    assert_ne!(failed, endpoint.local_addr().unwrap());
    let released = std::net::TcpListener::bind(failed).unwrap();
    drop((released, collision));
}

#[tokio::test]
async fn explicit_listener_pair_never_moves_an_occupied_operator_port() {
    let (server, _, root, _) = identities();
    let config = remote_quic::server_config(&server, &[root]).unwrap();
    // Keep the fixture's TCP reservation alive throughout the refused start.
    // An unreserved TCP port chosen from UDP's pool belongs to nobody here.
    let collision = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = collision.local_addr().unwrap();
    let mut reserved = false;
    let error = reserve_transports(address, &config, |_| {
        reserved = true;
        Ok(())
    })
    .await
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    assert!(
        !reserved,
        "configured TCP collision cannot choose another port"
    );
    assert_eq!(collision.local_addr().unwrap(), address);
}

#[path = "remote_renewal_checks.rs"]
mod renewal_checks;

/// Retain the real shared TLS builder for a pinned browser-auth origin.
pub(crate) fn server_material_for_name(name: &str) -> (Identity, crate::ca::CaMaterial) {
    let (server, _, _, material) = identities_for_name(name);
    (server, material)
}

/// Pre-authentication handshakes share one 64-slot budget across QUIC and
/// TCP/TLS. Sixty-four anonymous TCP sockets that never send a `ClientHello`
/// must not stop a certificate-holding host from completing its handshake
/// [40][134], #78.
#[tokio::test]
async fn claude_review_idle_anonymous_sockets_cannot_starve_host_handshakes() {
    let (server, host, root, _) = identities();
    let (store, _pool, _) = crate::enrollment::authority::tests::enrolled().await;
    let listeners = RemoteListeners::start(
        "127.0.0.1:0".parse().unwrap(),
        &server,
        std::slice::from_ref(&root),
        store,
        RemoteHosts::default(),
    )
    .await
    .unwrap();
    let address = listeners.local_addr().unwrap();
    let mut idle = Vec::new();
    for _ in 0..64 {
        idle.push(tokio::net::TcpStream::connect(address).await.unwrap());
    }
    // Let the accept loop hand every idle socket a handshake permit.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let client = remote_tls::client_config(&host, std::slice::from_ref(&root)).unwrap();
    let dialed = remote_tls::dial(address, "localhost", &client).await;
    drop(idle);
    assert!(
        dialed.is_ok(),
        "64 idle anonymous sockets exhausted every host handshake slot"
    );
}

#[path = "remote_probe_tests.rs"]
mod candidate_proofs;
#[cfg(feature = "ssh")]
#[path = "remote_ssh_tests.rs"]
pub(crate) mod ssh_bridge;

#[path = "remote_standby_tests.rs"]
mod standby;

#[path = "remote_listener_tests.rs"]
mod additional_listeners;

/// Live listeners serving a rotated server leaf (#559).
#[path = "server_leaf_listener_tests.rs"]
mod server_leaf_listeners;

/// The HTTPS agent link runs leg-B mutual TLS inside its WebSocket (#559).
#[path = "agent_https_link_tests.rs"]
mod agent_https_link;

/// Forged QUIC Initials and a real host's reconnect under them (#572).
#[path = "remote_retry_tests.rs"]
mod retry;

#[cfg(all(feature = "mesh-transport-proof", target_os = "linux"))]
#[path = "remote_mesh_namespace_tests.rs"]
pub(crate) mod mesh_namespace;

// Shared native fixtures prove replacement identity and cancelled delivery.
async fn adapter_connect_control(
    address: SocketAddr,
    identity: &Identity,
    root: &X509,
) -> (quinn::Endpoint, quinn::Connection, NativeChannel) {
    adapter_connect_control_with_window(address, identity, root, false).await
}
async fn adapter_connect_control_with_window(
    address: SocketAddr,
    identity: &Identity,
    root: &X509,
    limited: bool,
) -> (quinn::Endpoint, quinn::Connection, NativeChannel) {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config = remote_quic::client_config(identity, std::slice::from_ref(root)).unwrap();
    if limited {
        let mut transport = quinn::TransportConfig::default();
        transport
            .stream_receive_window(4096u32.into())
            .receive_window(8192u32.into());
        config.transport_config(Arc::new(transport));
    }
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (send, receive) = connection.open_bi().await.unwrap();
    let channel = NativeChannel::control(send, receive).unwrap();
    (endpoint, connection, channel)
}

fn adapter_hello() -> Frame<'static> {
    Frame::Hello {
        version: 1,
        caps: remote_quic::REMOTE_WRITER_BINDING,
        client_info: "fixture",
    }
}

/// Generates a fresh native pair for actor cancellation/backpressure regressions.
pub(crate) async fn native_link_pair() -> (
    Arc<RemoteLink>,
    infraternal_agent::remote_native::NativeChannel,
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
) {
    use infraternal_agent::remote_native::NativeChannel;
    let (server, node, root, _) = identities();
    let listener = quinn::Endpoint::server(
        remote_quic::server_config(&server, std::slice::from_ref(&root)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config = remote_quic::client_config(&node, std::slice::from_ref(&root)).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(4096u32.into())
        .receive_window(8192u32.into());
    config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(config);
    let outgoing = endpoint
        .connect(listener.local_addr().unwrap(), "localhost")
        .unwrap();
    let (peer, admitted) = tokio::join!(outgoing, async {
        listener.accept().await.unwrap().await.unwrap()
    });
    let peer = peer.unwrap();
    let (send, receive) = peer.open_bi().await.unwrap();
    let control = NativeChannel::control(send, receive).unwrap();
    let hello = Frame::Hello {
        version: 1,
        caps: remote_quic::REMOTE_WRITER_BINDING,
        client_info: "native cancellation fixture",
    };
    Transmit::default().send(&control, 0, &hello).await.unwrap();
    let link = Arc::new(RemoteLink::quic(admitted).await.unwrap());
    link.hello(&hello).unwrap();
    let mut wire = Vec::new();
    infraternal_protocol::encode_muxed_frame_into(0, &hello, &mut wire).unwrap();
    link.write(0, &hello, &wire).await.unwrap();
    assert!(matches!(
        Receive::default().next(&control).await.unwrap().frame,
        Frame::Hello { .. }
    ));
    let mut received = bytes::BytesMut::new();
    link.read(&mut received, &mut [0; 4096]).await.unwrap();
    (link, control, listener, endpoint, peer)
}

#[tokio::test]
async fn retired_native_writer_frames_cannot_close_or_ack_its_replacement() {
    let (server, node, root, _) = identities();
    let listener = quinn::Endpoint::server(
        remote_quic::server_config(&server, std::slice::from_ref(&root)).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = listener.local_addr().unwrap();
    let (old_sent, sent) = tokio::sync::oneshot::channel();
    let (done, keep_open) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let (_endpoint, connection, control) = adapter_connect_control(address, &node, &root).await;
        Transmit::default()
            .send(&control, 0, &adapter_hello())
            .await
            .unwrap();
        let mut control_rx = Receive::default();
        let response = control_rx.next(&control).await.unwrap();
        let binding = remote_quic::negotiate_binding(&connection, &response.frame).unwrap();
        let first =
            NativeChannel::terminal(remote_quic::accept_bound(&binding).await.unwrap()).unwrap();
        assert!(matches!(
            Receive::default().next(&first).await.unwrap().frame,
            Frame::AttachTerm { .. }
        ));
        Transmit::default()
            .send(&first, 42, &Frame::Ack { in_seq_acked: 10 })
            .await
            .unwrap();
        old_sent.send(()).unwrap();
        let second =
            NativeChannel::terminal(remote_quic::accept_bound(&binding).await.unwrap()).unwrap();
        assert!(matches!(
            Receive::default().next(&second).await.unwrap().frame,
            Frame::AttachTerm { .. }
        ));
        Transmit::default()
            .send(&second, 42, &Frame::Ack { in_seq_acked: 20 })
            .await
            .unwrap();
        let _ = keep_open.await;
    });
    let connection = listener.accept().await.unwrap().await.unwrap();
    let link = RemoteLink::quic(connection).await.unwrap();
    link.hello(&adapter_hello()).unwrap();
    let mut muxed = Vec::new();
    let greeting = adapter_hello();
    infraternal_protocol::encode_muxed_frame_into(0, &greeting, &mut muxed).unwrap();
    link.write(0, &greeting, &muxed).await.unwrap();
    let mut received = bytes::BytesMut::new();
    let mut scratch = vec![0; 4096];
    link.read(&mut received, &mut scratch).await.unwrap();
    received.clear();
    let attach = Frame::AttachTerm {
        session_id: &[1; 16],
        last_out_seq: 0,
        last_in_seq: 0,
    };
    muxed.clear();
    infraternal_protocol::encode_muxed_frame_into(42, &attach, &mut muxed).unwrap();
    link.write(42, &attach, &muxed).await.unwrap();
    sent.await.unwrap();
    let close = Frame::Close {
        code: 1000,
        reason: "rebind fixture",
    };
    let mut closing = Vec::new();
    infraternal_protocol::encode_muxed_frame_into(42, &close, &mut closing).unwrap();
    link.write(42, &close, &closing).await.unwrap();
    link.write(42, &attach, &muxed).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        link.read(&mut received, &mut scratch),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        infraternal_protocol::decode_muxed_frame(&received)
            .unwrap()
            .frame,
        Frame::Ack { in_seq_acked: 20 }
    );
    received.clear();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(25),
            link.read(&mut received, &mut scratch)
        )
        .await
        .is_err()
    );
    done.send(()).unwrap();
    peer.await.unwrap();
}

#[tokio::test]
async fn cancelled_native_read_retains_dequeued_packet() {
    let (link, control, _listener, _endpoint, _peer) = native_link_pair().await;
    let (ready, held) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    let held_link = link.clone();
    let holder = tokio::spawn(async move {
        held_link.hold_writer_map(ready, release_rx).await;
    });
    held.await.unwrap();
    Transmit::default()
        .send(
            &control,
            0,
            &Frame::Result {
                call_id: 91,
                ok: true,
                json: b"{}",
            },
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !link.control_packet_ready().await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut received = bytes::BytesMut::new();
    let mut scratch = [0; 4096];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            link.read(&mut received, &mut scratch)
        )
        .await
        .is_err()
    );
    release.send(()).unwrap();
    holder.await.unwrap();
    tokio::time::timeout(
        Duration::from_millis(100),
        link.read(&mut received, &mut scratch),
    )
    .await
    .expect("select cancellation must retain the dequeued frame")
    .unwrap();
    assert!(matches!(
        infraternal_protocol::decode_muxed_frame(&received)
            .unwrap()
            .frame,
        Frame::Result { call_id: 91, .. }
    ));
    received.clear();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(25),
            link.read(&mut received, &mut scratch)
        )
        .await
        .is_err(),
        "frame delivered only once"
    );
}

#[test]
fn remote_peer_routing_capability_does_not_retain_the_host_registry() {
    let hosts = RemoteHosts::default();
    let weak = std::sync::Arc::downgrade(&hosts.0);
    // The registry stores each admitted node channel, including its capability.
    // A strong handle here would form a cycle and retain actors after shutdown.
    let capability = hosts.peer_capability();
    drop(hosts);
    assert!(
        weak.upgrade().is_none(),
        "a node route capability retained its owning host registry"
    );
    drop(capability);
}

#[tokio::test]
async fn late_native_detach_after_peer_close_keeps_the_control_connection() {
    let (link, control, _listener, _endpoint, peer) = native_link_pair().await;
    let binding = remote_quic::negotiate_binding(&peer, &adapter_hello()).unwrap();
    let attach = Frame::AttachTerm {
        session_id: &[1; 16],
        last_out_seq: 0,
        last_in_seq: 0,
    };
    let mut wire = Vec::new();
    infraternal_protocol::encode_muxed_frame_into(42, &attach, &mut wire).unwrap();
    link.write(42, &attach, &wire).await.unwrap();
    let terminal =
        NativeChannel::terminal(remote_quic::accept_bound(&binding).await.unwrap()).unwrap();
    assert!(matches!(
        Receive::default().next(&terminal).await.unwrap().frame,
        Frame::AttachTerm { .. }
    ));
    let close = Frame::Close {
        code: 1000,
        reason: "terminal complete",
    };
    Transmit::default()
        .send(&terminal, 42, &close)
        .await
        .unwrap();
    let mut received = bytes::BytesMut::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        link.read(&mut received, &mut [0; 4096]),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        infraternal_protocol::decode_muxed_frame(&received)
            .unwrap()
            .frame,
        Frame::Close { .. }
    ));
    // The peer's close has already removed this native channel. A consumer
    // dropping its attachment later still produces the ordinary detach Close.
    wire.clear();
    infraternal_protocol::encode_muxed_frame_into(42, &close, &mut wire).unwrap();
    assert!(
        link.write(42, &close, &wire).await.is_ok(),
        "late detach rejected a retired native writer"
    );
    wire.clear();
    infraternal_protocol::encode_muxed_frame_into(1, &close, &mut wire).unwrap();
    assert!(
        link.write(1, &close, &wire).await.is_err(),
        "odd id accepted as native terminal cleanup"
    );
    let input = Frame::Input {
        in_seq: 0,
        bytes: b"retired input",
    };
    wire.clear();
    infraternal_protocol::encode_muxed_frame_into(42, &input, &mut wire).unwrap();
    assert!(
        link.write(42, &input, &wire).await.is_err(),
        "data recreated a retired writer"
    );
    let ping = Frame::Ping {
        nonce: 73,
        sent_us: 0,
    };
    wire.clear();
    infraternal_protocol::encode_muxed_frame_into(0, &ping, &mut wire).unwrap();
    link.write(0, &ping, &wire).await.unwrap();
    assert!(matches!(
        Receive::default().next(&control).await.unwrap().frame,
        Frame::Ping { nonce: 73, .. }
    ));
    let response = Frame::Pong {
        nonce: 73,
        sent_us: 0,
    };
    Transmit::default()
        .send(&control, 0, &response)
        .await
        .unwrap();
    received.clear();
    tokio::time::timeout(
        Duration::from_secs(2),
        link.read(&mut received, &mut [0; 4096]),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        infraternal_protocol::decode_muxed_frame(&received)
            .unwrap()
            .frame,
        Frame::Pong { nonce: 73, .. }
    ));
    assert!(
        peer.close_reason().is_none(),
        "terminal retirement closed the host transport"
    );
}

#[tokio::test]
async fn late_native_detach_after_peer_stop_keeps_the_control_connection() {
    let (link, control, _listener, _endpoint, peer) = native_link_pair().await;
    let binding = remote_quic::negotiate_binding(&peer, &adapter_hello()).unwrap();
    let attach = Frame::AttachTerm {
        session_id: &[1; 16],
        last_out_seq: 0,
        last_in_seq: 0,
    };
    let mut wire = Vec::new();
    infraternal_protocol::encode_muxed_frame_into(42, &attach, &mut wire).unwrap();
    link.write(42, &attach, &wire).await.unwrap();
    let mut terminal = remote_quic::accept_bound(&binding).await.unwrap();
    let mut raw = Vec::new();
    infraternal_protocol::encode_frame_into(&attach, &mut raw).unwrap();
    let mut received_attach = vec![0; raw.len()];
    terminal
        .receive
        .read_exact(&mut received_attach)
        .await
        .unwrap();
    assert_eq!(received_attach, raw);
    let before = link.test_received_stop_sending().unwrap();
    terminal.receive.stop(0u32.into()).unwrap();
    // Synchronize with the authenticated engine counter, rather than guessing
    // when the peer's STOP_SENDING packet reached the server's sender.
    tokio::time::timeout(Duration::from_secs(2), async {
        while link.test_received_stop_sending().unwrap() == before {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let close = Frame::Close {
        code: 1000,
        reason: "detached",
    };
    wire.clear();
    infraternal_protocol::encode_muxed_frame_into(42, &close, &mut wire).unwrap();
    assert!(
        link.write(42, &close, &wire).await.is_ok(),
        "late detach propagated a writer-local STOP_SENDING"
    );
    let ping = Frame::Ping {
        nonce: 89,
        sent_us: 0,
    };
    wire.clear();
    infraternal_protocol::encode_muxed_frame_into(0, &ping, &mut wire).unwrap();
    link.write(0, &ping, &wire).await.unwrap();
    assert!(matches!(
        Receive::default().next(&control).await.unwrap().frame,
        Frame::Ping { nonce: 89, .. }
    ));
    assert!(peer.close_reason().is_none());
}

#[path = "remote_ping_flood_tests.rs"]
mod ping_flood;

/// A promotion closes host terminal admission until its final census and handover finish.
#[tokio::test]
async fn promotion_blocks_new_terminal_admission_until_its_guard_drops() {
    let hosts = RemoteHosts::default();
    let host = Uuid::from_u128(0x522);

    let promotion = hosts.block_terminal_opens(host).await.unwrap();
    assert!(hosts.admit_terminal_open(host).is_err());

    drop(promotion);
    assert!(hosts.admit_terminal_open(host).is_ok());
}

/// D393: only the promotion guard's bit reads as "being upgraded", and it ends with the guard.
///
/// A full open counter and a poisoned admission map are refused too, but as `Unavailable`: a broken
/// map must not tell every person that every host is being upgraded.
#[tokio::test]
async fn only_the_promotion_guard_refuses_as_upgrading() {
    let hosts = RemoteHosts::default();
    let host = Uuid::from_u128(0x524);
    let promotion = hosts.block_terminal_opens(host).await.unwrap();
    assert_eq!(
        hosts.admit_terminal_open(host).err(),
        Some(AdmissionRefused::Upgrading)
    );
    assert!(hosts.admit_terminal_open(Uuid::from_u128(0x525)).is_ok());
    drop(promotion);
    assert!(hosts.admit_terminal_open(host).is_ok());

    let full = hosts.terminal_admission(host).unwrap();
    full.state.store(OPEN_COUNT_MASK, AtomicOrdering::Release);
    assert_eq!(
        hosts.admit_terminal_open(host).err(),
        Some(AdmissionRefused::Unavailable)
    );
    full.state.store(0, AtomicOrdering::Release);

    let map = std::sync::Arc::clone(&hosts.10);
    let poisoned = std::thread::spawn(move || {
        let _held = map.lock().unwrap();
        panic!("poison the admission map on purpose");
    })
    .join();
    assert!(poisoned.is_err());
    assert_eq!(
        hosts.admit_terminal_open(host).err(),
        Some(AdmissionRefused::Unavailable)
    );
}

/// A promotion waits for open sessions admitted before it closed the host gate.
#[tokio::test]
async fn promotion_waits_for_an_admitted_terminal_open_to_finish() {
    let hosts = std::sync::Arc::new(RemoteHosts::default());
    let host = Uuid::from_u128(0x523);
    let in_flight = hosts.admit_terminal_open(host).unwrap();
    let promotion_hosts = std::sync::Arc::clone(&hosts);
    let (ready, mut promotion_ready) = tokio::sync::oneshot::channel();
    let promotion = tokio::spawn(async move {
        let guard = promotion_hosts.block_terminal_opens(host).await.unwrap();
        let _ = ready.send(());
        guard
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if hosts.admit_terminal_open(host).is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!promotion.is_finished());
    assert!(promotion_ready.try_recv().is_err());

    drop(in_flight);
    tokio::time::timeout(Duration::from_secs(5), &mut promotion_ready)
        .await
        .unwrap()
        .unwrap();
    let promotion = promotion.await.unwrap();
    assert!(hosts.admit_terminal_open(host).is_err());
    drop(promotion);
    assert!(hosts.admit_terminal_open(host).is_ok());
}

/// A server that is not root refuses to lease a remote listener port below
/// 1024 on a mesh address, with `PermissionDenied` and a message naming the
/// port, instead of trying a bind that cannot succeed (D436, #892). Root may
/// lease any port, and every port from 1024 up (the default 7443 included)
/// is allowed either way. The check takes "is root" as a value, so this runs
/// as a normal user.
#[test]
fn lease_port_below_1024_refused_unless_root() {
    for port in [1, 80, 443, 1023] {
        let error = super::lease_port_allowed(port, false).expect_err("low port allowed");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error.to_string().contains(&port.to_string()),
            "message does not name the port: {error}"
        );
        super::lease_port_allowed(port, true).expect("root may lease a low port");
    }
    for port in [1024, 7443, u16::MAX] {
        super::lease_port_allowed(port, false).expect("unprivileged port refused");
        super::lease_port_allowed(port, true).expect("unprivileged port refused for root");
    }
}
