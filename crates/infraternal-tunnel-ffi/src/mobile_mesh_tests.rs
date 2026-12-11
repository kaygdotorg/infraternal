//! Cut an authenticated control stream while a real `WireGuard` packet flow is alive.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::{
    DeviceJoin, DeviceSigner, ForeignSigner, ServerLeafMemory,
    packet_flow::DevicePacketSettingsCompletion,
};
use infraternal_link::{
    device::DEVICE_MESH_CAP,
    enrollment::Mode,
    identity::ClientIdentity,
    quic::{ALPN, root_store},
    transport::{Receive, Transmit},
};
use infraternal_mesh_node::{engine::node::NodeStore, policy::model::PublicKey};
use infraternal_plugin_api::channel::Channel;
use infraternal_protocol::Frame;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    sign::Signer,
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
    },
};
use quinn::rustls::{
    self,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use std::{
    fs::{self, DirBuilder},
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    os::unix::fs::DirBuilderExt,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex as AsyncMutex,
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use uuid::Uuid;

/// Limit each packet or coordinator exchange while testing on a shared host.
const WAIT: Duration = Duration::from_secs(10);

/// Fixture signer sends public bytes and signatures through the same boundary as Swift.
struct PhoneSigner(PKey<Private>);

impl DeviceSigner for PhoneSigner {
    /// Supply the enrolled public key.
    fn public_key_spki(&self) -> Vec<u8> {
        self.0.public_key_to_der().unwrap()
    }

    /// Sign the TLS fixture transcript with the test P-256 key.
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, TunnelError> {
        Signer::new(MessageDigest::sha256(), &self.0)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(&message))
            .map_err(|_| TunnelError::Runtime)
    }
}

/// Issue an in-memory CA or TLS leaf. The given URI binds a relay or host id.
fn certificate(
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    server: bool,
    uri: Option<&str>,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, openssl::bn::MsbOption::ONE, false).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(issuer.map_or(name.as_ref(), |(ca, _)| ca.subject_name()))
        .unwrap();
    cert.set_pubkey(key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if let Some((ca, signer)) = issuer {
        let mut usages = ExtendedKeyUsage::new();
        if server {
            usages.server_auth();
        } else {
            usages.client_auth();
        }
        cert.append_extension(usages.build().unwrap()).unwrap();
        let mut names = SubjectAlternativeName::new();
        names.dns("localhost");
        if let Some(uri) = uri {
            names.uri(uri);
        }
        let san = names.build(&cert.x509v3_context(Some(ca), None)).unwrap();
        cert.append_extension(san).unwrap();
        cert.sign(signer, MessageDigest::null()).unwrap();
    } else {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
            .unwrap();
        cert.sign(key, MessageDigest::null()).unwrap();
    }
    cert.build()
}

/// Make an in-memory deployment CA and one device and control listener.
fn identities() -> (Arc<Joined>, TlsAcceptor) {
    FixtureAuthority::new().device()
}

/// Issue all the authorities that a device pair uses from the same deployment root.
struct FixtureAuthority {
    /// Shared deployment root.
    certificate: X509,
    /// Signs the fixture's three distinct certificate roles.
    key: PKey<Private>,
}

impl FixtureAuthority {
    /// Create a disposable in-memory deployment root.
    fn new() -> Self {
        let key = PKey::generate_ed25519().unwrap();
        let certificate = certificate(&key, None, false, None);
        Self { certificate, key }
    }

    /// Mint a distinct P-256 enrolled device and a listener for its control carrier.
    fn device(&self) -> (Arc<Joined>, TlsAcceptor) {
        let issuer = Some((&self.certificate, &self.key));
        let host_id = Uuid::new_v4();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let phone_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let phone = certificate(
            &phone_key,
            issuer,
            false,
            Some(&format!("urn:infraternal:host:{host_id}")),
        );
        let server_key = PKey::generate_ed25519().unwrap();
        let server = certificate(&server_key, issuer, true, None);
        let root = CertificateDer::from(self.certificate.to_der().unwrap());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store(std::slice::from_ref(&root)).unwrap()),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(server.to_der().unwrap())],
                PrivatePkcs8KeyDer::from(server_key.private_key_to_pkcs8().unwrap()).into(),
            )
            .unwrap();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let joined = Joined {
            host_id,
            mode: Mode::Device,
            identity: ClientIdentity {
                chain: vec![CertificateDer::from(phone.to_der().unwrap())],
                signer: Arc::new(ForeignSigner(Arc::new(PhoneSigner(phone_key)))),
            },
            ca: root,
            server_name: "localhost".to_owned(),
            public_origin: "https://localhost".to_owned(),
            endpoint: None,
            https_notice: None,
        };
        (Arc::new(joined), TlsAcceptor::from(Arc::new(config)))
    }

    /// Mint the server-purpose relay identity with a relay URI distinct from control TLS.
    fn relay(&self) -> infraternal_plugin_relay::tls::Credentials {
        let key = PKey::generate_ed25519().unwrap();
        let uri = format!(
            "{}{}",
            infraternal_plugin_relay::tls::RELAY_URI,
            Uuid::new_v4()
        );
        let leaf = certificate(&key, Some((&self.certificate, &self.key)), true, Some(&uri));
        infraternal_plugin_relay::tls::Credentials::from_der(
            leaf.to_der().unwrap(),
            key.private_key_to_pkcs8().unwrap(),
            vec![self.certificate.to_der().unwrap()],
        )
    }
}

/// A disposable provider state directory with one reserved loopback UDP port.
struct FixtureDirectory(PathBuf);

impl FixtureDirectory {
    /// Create a root private to this test and seed the worker's port.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("mobile-{}", Uuid::new_v4()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let directory = Self(path);
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        ProviderStore::open(&directory.0)
            .unwrap()
            .record_listen_port(socket.local_addr().unwrap().port())
            .unwrap();
        directory
    }
}

impl Drop for FixtureDirectory {
    /// Retire only this fixture's private files.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Records installed and cleared settings without touching host routes.
#[derive(Default)]
struct Settings {
    /// Count complete installs.
    installed: AtomicUsize,
    /// Signal the worker's final settings cleanup.
    cleared: tokio::sync::Notify,
}

impl DevicePacketSettingsOwner for Settings {
    /// Apply a fixture-only settings transaction.
    fn install_settings(
        &self,
        settings: Option<crate::packet_flow::DevicePacketSettings>,
        completion: Arc<crate::packet_flow::DevicePacketSettingsCompletion>,
    ) {
        if settings.is_some() {
            self.installed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cleared.notify_one();
        }
        completion.finish(true);
    }
}

/// The coordinator half of one in-memory mutual TLS stream.
struct Control {
    /// Read exactly one ordered stream.
    reader: AsyncMutex<ReadHalf<TlsStream<DuplexStream>>>,
    /// Serialize coordinator replies and requests.
    writer: AsyncMutex<WriteHalf<TlsStream<DuplexStream>>>,
}

impl Channel for Control {
    /// Read coordinator wire bytes.
    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.reader.lock().await.read(bytes).await
    }

    /// Send a complete mux frame.
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        writer.write_all(bytes).await?;
        writer.flush().await
    }
}

impl Control {
    /// Authenticate both ends without granting mesh control.
    async fn authenticate(
        session: Arc<DeviceMeshSession>,
        acceptor: &TlsAcceptor,
    ) -> (Self, JoinHandle<()>) {
        let (device, server) = tokio::io::duplex(64 * 1024);
        let worker = tokio::spawn(session.run(device, || {}));
        let tls = acceptor.accept(server).await.unwrap();
        let (reader, writer) = tokio::io::split(tls);
        let control = Self {
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(writer),
        };
        (control, worker)
    }

    /// Negotiate the real mesh stream after authentication.
    async fn open(
        session: Arc<DeviceMeshSession>,
        acceptor: &TlsAcceptor,
    ) -> (Self, JoinHandle<()>) {
        let (control, worker) = Self::authenticate(session, acceptor).await;
        let mut receive = Receive::default();
        let first = receive.next(&control).await.unwrap().frame;
        assert!(matches!(
            first,
            Frame::Hello {
                caps: DEVICE_MESH_CAP,
                ..
            }
        ));
        Transmit::default()
            .send(
                &control,
                0,
                &Frame::Hello {
                    version: 1,
                    caps: DEVICE_MESH_CAP,
                    client_info: "fixture",
                },
            )
            .await
            .unwrap();
        (control, worker)
    }

    /// Return the same authenticated pre-Hello close as the HTTP device route.
    async fn refuse(session: Arc<DeviceMeshSession>, acceptor: &TlsAcceptor, code: u32) {
        let (control, worker) = Self::authenticate(session, acceptor).await;
        Transmit::default()
            .send(
                &control,
                0,
                &Frame::Close {
                    code: u16::try_from(code).unwrap(),
                    reason: "",
                },
            )
            .await
            .unwrap();
        worker.await.unwrap();
    }

    /// Send one coordinator request and decode its matching reply. Relay wakes the device
    /// sends in between are passed over, as the server's device link does (#837).
    async fn call(&self, action: DeviceMeshAction, input: &[u8]) -> serde_json::Value {
        Transmit::default()
            .send(
                self,
                0,
                &Frame::Call {
                    call_id: 7,
                    action_id: action.name(),
                    input_json: input,
                },
            )
            .await
            .unwrap();
        let mut receive = Receive::default();
        loop {
            match receive.next(self).await.unwrap().frame {
                Frame::MeshRelayWake(_) => {}
                Frame::Result {
                    call_id: 7,
                    ok: true,
                    json,
                } => return serde_json::from_slice(json).unwrap(),
                _ => panic!("coordinator call rejected"),
            }
        }
    }
}

/// The values needed to route packets from one fixture node to the other.
#[derive(serde::Deserialize)]
struct PeerIdentity {
    /// Live `WireGuard` key.
    public_key: PublicKey,
    /// Port bound on loopback.
    port: u16,
}

/// Build a one-port policy. A midstream TCP packet cannot create a new flow.
fn snapshot(a: &PeerIdentity, b: &PeerIdentity, left: bool, authority: &str) -> Vec<u8> {
    let (local, remote, own, other) = if left { (1, 2, a, b) } else { (2, 1, b, a) };
    let port_policy = json!({"Ports":[{"protocol":"Tcp","number":443}]});
    let (inbound, outbound) = if left {
        (json!("None"), port_policy)
    } else {
        (port_policy, json!("None"))
    };
    serde_json::to_vec(&json!({
        "local_key": own.public_key, "authority_epoch": authority,
        "node": local, "version": 1, "index": 0, "last": true,
        "addresses": {"ipv4":format!("10.254.0.{local}"),"ipv6":format!("fd01::{local}")},
        "default_policy":"Deny",
        "upserted":{(remote.to_string()):{
            "peer":{"key":other.public_key,"addresses":{"ipv4":format!("10.254.0.{remote}"),
                "ipv6":format!("fd01::{remote}")}, "endpoint":format!("127.0.0.1:{}",other.port)},
            "inbound":inbound,"outbound":outbound
        }},
        "peer_names":{(remote.to_string()):"fixture-peer"},
        "removed":[]
    }))
    .unwrap()
}

/// Create a packet in the test TCP flow. Its IP header stays inside the packet adapters.
fn tcp(left: bool, flags: u8, sequence: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    let (src, dst, sport, dport) = if left {
        (1, 2, 40000_u16, 443_u16)
    } else {
        (2, 1, 443, 40000)
    };
    let mut packet = vec![0_u8; 40 + payload.len()];
    let length = u16::try_from(packet.len()).unwrap();
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[10, 254, 0, src]);
    packet[16..20].copy_from_slice(&[10, 254, 0, dst]);
    packet[20..22].copy_from_slice(&sport.to_be_bytes());
    packet[22..24].copy_from_slice(&dport.to_be_bytes());
    packet[24..28].copy_from_slice(&sequence.to_be_bytes());
    packet[28..32].copy_from_slice(&ack.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    packet[34..36].copy_from_slice(&1024_u16.to_be_bytes());
    packet[40..].copy_from_slice(payload);
    packet
}

/// Exchange one plaintext packet through the two live encrypted packet adapters.
async fn deliver(sender: &DevicePacketFlow, receiver: &DevicePacketFlow, packet: Vec<u8>) {
    sender.submit_packets(vec![packet.clone()]).await.unwrap();
    let packets = tokio::time::timeout(WAIT, receiver.take_packets())
        .await
        .unwrap();
    assert_eq!(packets, vec![packet]);
}

/// A provider whose first real settings install never completes on its own.
#[derive(Default)]
struct StalledSettings {
    /// Hands the held completion to the test.
    held: Mutex<Option<tokio::sync::oneshot::Sender<Arc<DevicePacketSettingsCompletion>>>>,
    /// Signal the worker's final settings cleanup.
    cleared: tokio::sync::Notify,
}

impl DevicePacketSettingsOwner for StalledSettings {
    /// Keep the first install pending, and finish everything else at once.
    fn install_settings(
        &self,
        settings: Option<crate::packet_flow::DevicePacketSettings>,
        completion: Arc<DevicePacketSettingsCompletion>,
    ) {
        if settings.is_none() {
            self.cleared.notify_one();
        } else if let Some(held) = self.held.lock().unwrap().take() {
            let _ = held.send(completion);
            return;
        }
        completion.finish(true);
    }
}

/// Closing a session never waits for an OS settings call, and the stalled node is
/// still torn down (J1400 P1-2).
#[tokio::test]
async fn close_does_not_wait_for_a_stalled_settings_install() {
    let directory = FixtureDirectory::new();
    let (joined, acceptor) = identities();
    let (held, stalled) = tokio::sync::oneshot::channel();
    let settings = Arc::new(StalledSettings {
        held: Mutex::new(Some(held)),
        ..StalledSettings::default()
    });
    let session = DeviceMeshSession::new(
        directory.0.clone(),
        settings.clone(),
        joined,
        Arc::default(),
    )
    .unwrap();
    let (control, worker) = Control::open(Arc::clone(&session), &acceptor).await;
    let identity: PeerIdentity =
        serde_json::from_value(control.call(DeviceMeshAction::Identity, b"{}").await).unwrap();
    let other = PeerIdentity {
        public_key: PublicKey([7; 32]),
        port: 9,
    };
    let configuration = snapshot(
        &identity,
        &other,
        true,
        "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
    );
    Transmit::default()
        .send(
            &control,
            0,
            &Frame::Call {
                call_id: 9,
                action_id: DeviceMeshAction::Configure.name(),
                input_json: &configuration,
            },
        )
        .await
        .unwrap();
    // Held for the whole test: the platform never answers this install.
    let completion = tokio::time::timeout(WAIT, stalled).await.unwrap().unwrap();

    let (closed, wait_closed) = tokio::sync::oneshot::channel();
    let closing = Arc::clone(&session);
    std::thread::spawn(move || {
        closing.close();
        let _ = closed.send(());
    });
    let returned = tokio::time::timeout(Duration::from_secs(1), wait_closed).await;
    if returned.is_err() {
        // Release a blocked close so the failing test can end.
        completion.finish(true);
    }
    assert!(returned.is_ok(), "close waited for the settings install");
    assert!(session.is_retired());
    assert!(session.packet_flow().is_err());
    let torn_down = tokio::time::timeout(Duration::from_secs(2), settings.cleared.notified()).await;
    assert!(torn_down.is_ok(), "the stalled node was not torn down");
    drop(control);
    worker.await.unwrap();
}

/// A provider that takes a while to confirm that its settings were cleared.
#[derive(Default)]
struct SlowClearSettings {
    /// Set once the delayed clear has been confirmed.
    cleared: Arc<std::sync::atomic::AtomicBool>,
}

impl DevicePacketSettingsOwner for SlowClearSettings {
    /// Install at once, and confirm a clear from another thread after a delay.
    fn install_settings(
        &self,
        settings: Option<crate::packet_flow::DevicePacketSettings>,
        completion: Arc<DevicePacketSettingsCompletion>,
    ) {
        if settings.is_some() {
            completion.finish(true);
            return;
        }
        let cleared = Arc::clone(&self.cleared);
        std::thread::spawn(move || {
            // sleep: the platform's slow settings callback is the condition under test.
            std::thread::sleep(Duration::from_millis(300));
            cleared.store(true, Ordering::Release);
            completion.finish(true);
        });
    }
}

/// A re-join starts its node although the replaced one is still clearing its
/// settings, and only after that clear (J1400 P1-1).
#[tokio::test]
async fn a_replacement_session_waits_for_the_previous_node_to_stop() {
    let directory = FixtureDirectory::new();
    let (joined, acceptor) = identities();
    let old_settings = Arc::new(SlowClearSettings::default());
    let old = DeviceMeshSession::new(
        directory.0.clone(),
        old_settings.clone(),
        Arc::clone(&joined),
        Arc::default(),
    )
    .unwrap();
    let (control, worker) = Control::open(Arc::clone(&old), &acceptor).await;
    control.call(DeviceMeshAction::Identity, b"{}").await;
    old.close();
    drop(control);
    worker.await.unwrap();

    let new = DeviceMeshSession::new(
        directory.0.clone(),
        Arc::new(Settings::default()),
        joined,
        Arc::default(),
    )
    .unwrap();
    let (control, worker) = Control::open(Arc::clone(&new), &acceptor).await;
    let answered = tokio::time::timeout(WAIT, async {
        control.call(DeviceMeshAction::Identity, b"{}").await
    })
    .await;
    assert!(answered.is_ok(), "the replacement did not answer");
    assert!(new.packet_flow().is_ok(), "the replacement has no node");
    assert!(
        old_settings.cleared.load(Ordering::Acquire),
        "the replacement started before the old settings were cleared"
    );
    new.close();
    drop(control);
    worker.await.unwrap();
}

/// A shutdown returns only after the node has cleared its settings and released
/// its state, so the provider can report the tunnel stopped (J1400 P1-1).
#[tokio::test]
async fn shutdown_waits_for_the_node_to_release_its_state() {
    let directory = FixtureDirectory::new();
    let (joined, acceptor) = identities();
    let settings = Arc::new(SlowClearSettings::default());
    let session = DeviceMeshSession::new(
        directory.0.clone(),
        settings.clone(),
        joined,
        Arc::default(),
    )
    .unwrap();
    let (control, worker) = Control::open(Arc::clone(&session), &acceptor).await;
    control.call(DeviceMeshAction::Identity, b"{}").await;
    tokio::time::timeout(WAIT, session.shutdown())
        .await
        .unwrap();
    assert!(settings.cleared.load(Ordering::Acquire));
    assert!(ProviderStore::open(&directory.0).is_ok());
    drop(control);
    worker.await.unwrap();
}

/// A provider that hands each settings clear to the test and answers nothing itself.
#[derive(Default)]
struct HeldClear(Mutex<Option<tokio::sync::oneshot::Sender<Arc<DevicePacketSettingsCompletion>>>>);

impl DevicePacketSettingsOwner for HeldClear {
    /// Install at once, and keep the first clear pending.
    fn install_settings(
        &self,
        settings: Option<crate::packet_flow::DevicePacketSettings>,
        completion: Arc<DevicePacketSettingsCompletion>,
    ) {
        if settings.is_none()
            && let Some(held) = self.0.lock().unwrap().take()
        {
            let _ = held.send(completion);
            return;
        }
        completion.finish(true);
    }
}

/// The state stays held while a settings clear is unconfirmed, however long the
/// platform takes, so a replacement cannot start under it (J1409 P2).
#[tokio::test]
async fn an_unconfirmed_clear_keeps_the_state_held() {
    let directory = FixtureDirectory::new();
    let (joined, acceptor) = identities();
    let (held, clear) = tokio::sync::oneshot::channel();
    let session = DeviceMeshSession::new(
        directory.0.clone(),
        Arc::new(HeldClear(Mutex::new(Some(held)))),
        joined,
        Arc::default(),
    )
    .unwrap();
    let (control, worker) = Control::open(Arc::clone(&session), &acceptor).await;
    control.call(DeviceMeshAction::Identity, b"{}").await;
    session.close();
    drop(control);
    worker.await.unwrap();
    let completion = tokio::time::timeout(WAIT, clear).await.unwrap().unwrap();
    // sleep: longer than the deadline that bounds an install, which a clear must outlast.
    tokio::time::sleep(REPLY_DEADLINE + Duration::from_millis(500)).await;
    assert!(
        ProviderStore::open(&directory.0).is_err(),
        "the state was released before the platform confirmed the clear"
    );
    completion.finish(true);
    tokio::time::timeout(WAIT, session.shutdown())
        .await
        .unwrap();
    assert!(ProviderStore::open(&directory.0).is_ok());
}

/// A carrier cancelled while its attach waits for the node takes no generation, so
/// the connection that is still live keeps being served (J1409 P2).
#[tokio::test]
async fn a_cancelled_attach_does_not_replace_the_live_connection() {
    let directory = FixtureDirectory::new();
    let (joined, acceptor) = identities();
    let (held, stalled) = tokio::sync::oneshot::channel();
    let settings = Arc::new(StalledSettings {
        held: Mutex::new(Some(held)),
        ..StalledSettings::default()
    });
    let session =
        DeviceMeshSession::new(directory.0.clone(), settings, joined, Arc::default()).unwrap();
    let (live, live_worker) = Control::open(Arc::clone(&session), &acceptor).await;
    let identity: PeerIdentity =
        serde_json::from_value(live.call(DeviceMeshAction::Identity, b"{}").await).unwrap();
    let other = PeerIdentity {
        public_key: PublicKey([7; 32]),
        port: 9,
    };
    let configuration = snapshot(
        &identity,
        &other,
        true,
        "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
    );
    Transmit::default()
        .send(
            &live,
            0,
            &Frame::Call {
                call_id: 9,
                action_id: DeviceMeshAction::Configure.name(),
                input_json: &configuration,
            },
        )
        .await
        .unwrap();
    // The live connection now holds the node while its settings install waits.
    let completion = tokio::time::timeout(WAIT, stalled).await.unwrap().unwrap();
    let (cancelled, cancelled_worker) = Control::open(Arc::clone(&session), &acceptor).await;
    // sleep: let the second carrier reach its attach, which waits for the node.
    tokio::time::sleep(Duration::from_millis(200)).await;
    cancelled_worker.abort();
    let _ = cancelled_worker.await;
    completion.finish(true);
    let mut receive = Receive::default();
    assert!(matches!(
        receive.next(&live).await.unwrap().frame,
        Frame::Result {
            call_id: 9,
            ok: true,
            ..
        }
    ));
    // sleep: let the cancelled attach, still blocked until now, run to its end.
    tokio::time::sleep(Duration::from_millis(200)).await;
    Transmit::default()
        .send(
            &live,
            0,
            &Frame::Call {
                call_id: 10,
                action_id: DeviceMeshAction::Identity.name(),
                input_json: b"{}",
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(
            receive.next(&live).await.unwrap().frame,
            Frame::Result {
                call_id: 10,
                ok: true,
                ..
            }
        ),
        "the cancelled attach took the live connection's place"
    );
    session.close();
    drop((live, cancelled));
    live_worker.await.unwrap();
}

/// Hands an enrolled signer back across the Swift boundary, as a restored key handle does.
struct SameKey(Arc<dyn infraternal_link::identity::IdentitySigner>);

impl DeviceSigner for SameKey {
    /// The enrolled public key.
    fn public_key_spki(&self) -> Vec<u8> {
        self.0.public_key_spki()
    }

    /// Sign with the enrolled key.
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, TunnelError> {
        self.0.sign(&message).map_err(|_| TunnelError::Runtime)
    }
}

/// Keeps the last server-leaf time reported to it.
#[derive(Default)]
struct LeafMemory(Mutex<Option<i64>>);

impl ServerLeafMemory for LeafMemory {
    /// Record the raised value.
    fn remember_server_leaf(&self, not_before: i64) {
        *self.0.lock().unwrap() = Some(not_before);
    }
}

/// A restored enrollment starts its mesh node and authenticates without a new join,
/// and reports the server leaf it accepts.
#[tokio::test]
async fn a_restored_enrollment_connects_without_a_new_join() {
    let directory = FixtureDirectory::new();
    let (joined, acceptor) = identities();
    let record = joined.to_stored().unwrap();
    let memory = Arc::new(LeafMemory::default());
    let join = DeviceJoin::restore(
        Arc::new(SameKey(Arc::clone(&joined.identity.signer))),
        record.clone(),
        None,
        memory.clone(),
    )
    .unwrap();
    assert_eq!(join.stored_enrolment().unwrap(), record);
    let session = join
        .mesh_session(
            directory.0.to_str().unwrap().to_owned(),
            Arc::new(Settings::default()),
        )
        .unwrap();
    let (control, worker) = Control::open(Arc::clone(&session), &acceptor).await;
    control.call(DeviceMeshAction::Identity, b"{}").await;
    assert!(join.server_leaf().is_some());
    assert_eq!(*memory.0.lock().unwrap(), join.server_leaf());
    session.close();
    drop(control);
    worker.await.unwrap();
    // The join owns its own runtime, which cannot be dropped inside this one.
    tokio::task::spawn_blocking(move || drop(join))
        .await
        .unwrap();
}

/// An existing TCP flow survives EOF and an authenticated replacement with a new server epoch.
#[tokio::test]
async fn tcp_flow_survives_an_authenticated_carrier_replacement() {
    let left_dir = FixtureDirectory::new();
    let right_dir = FixtureDirectory::new();
    let (joined, acceptor) = identities();
    let left_settings = Arc::new(Settings::default());
    let right_settings = Arc::new(Settings::default());
    let left = DeviceMeshSession::new(
        left_dir.0.clone(),
        left_settings.clone(),
        Arc::clone(&joined),
        Arc::default(),
    )
    .unwrap();
    let right = DeviceMeshSession::new(
        right_dir.0.clone(),
        right_settings.clone(),
        joined,
        Arc::default(),
    )
    .unwrap();
    tokio::time::timeout(WAIT, async {
        let (a, a_worker) = Control::open(Arc::clone(&left), &acceptor).await;
        let (b, b_worker) = Control::open(Arc::clone(&right), &acceptor).await;
        let plain = a.call(DeviceMeshAction::Identity, b"{}").await;
        assert!(plain.get("dns_names").is_none());
        let named = a
            .call(DeviceMeshAction::Identity, br#"{"dns_names":true}"#)
            .await;
        assert_eq!(named["dns_names"], true);
        let a_identity: PeerIdentity = serde_json::from_value(named).unwrap();
        let b_identity: PeerIdentity =
            serde_json::from_value(b.call(DeviceMeshAction::Identity, b"{}").await).unwrap();
        let epoch = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa";
        assert_eq!(
            a.call(
                DeviceMeshAction::Configure,
                &snapshot(&a_identity, &b_identity, true, epoch)
            )
            .await["applied"],
            true
        );
        assert_eq!(
            b.call(
                DeviceMeshAction::Configure,
                &snapshot(&a_identity, &b_identity, false, epoch)
            )
            .await["applied"],
            true
        );
        assert_eq!(
            left.peer_paths().unwrap()[0].name.as_deref(),
            Some("fixture-peer")
        );
        let a_flow = left.packet_flow().unwrap();
        let b_flow = right.packet_flow().unwrap();
        deliver(&a_flow, &b_flow, tcp(true, 0x02, 100, 0, b"")).await;
        deliver(&b_flow, &a_flow, tcp(false, 0x12, 200, 101, b"")).await;
        deliver(&a_flow, &b_flow, tcp(true, 0x10, 101, 201, b"")).await;
        drop(a);
        a_worker.await.unwrap();
        Control::refuse(Arc::clone(&left), &acceptor, close::UNAVAILABLE).await;
        assert!(!left.is_retired());
        deliver(&a_flow, &b_flow, tcp(true, 0x18, 101, 201, b"before")).await;

        let (replacement, replacement_worker) = Control::open(Arc::clone(&left), &acceptor).await;
        let new_epoch = "bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb";
        assert_eq!(
            replacement
                .call(
                    DeviceMeshAction::Configure,
                    &snapshot(&a_identity, &b_identity, true, new_epoch)
                )
                .await["applied"],
            true
        );
        assert!(Arc::ptr_eq(&a_flow, &left.packet_flow().unwrap()));
        assert_eq!(left_settings.installed.load(Ordering::Relaxed), 1);
        deliver(&a_flow, &b_flow, tcp(true, 0x18, 107, 201, b"after")).await;
        drop(replacement);
        replacement_worker.await.unwrap();
        Control::refuse(Arc::clone(&left), &acceptor, close::REVOKED).await;
        assert!(left.is_retired());
        assert!(left.packet_flow().is_err());
        left_settings.cleared.notified().await;
        right.close();
        b_worker.await.unwrap();
        right_settings.cleared.notified().await;
    })
    .await
    .unwrap();
}

/// A platform stand-in that forwards ordered bytes only over process-local pipes.
struct LocalRelayWebSocket {
    /// The relay role that accepts the inner mutual TLS.
    acceptor: infraternal_plugin_relay::relay::StreamAcceptor,
    /// Keep the test pumps on the test runtime so they end if the test fails.
    runtime: tokio::runtime::Handle,
}

impl DeviceRelayWebSocket for LocalRelayWebSocket {
    /// Bridge the mobile relay to the real relay role on an in-memory transport.
    fn open_relay_socket(
        &self,
        carrier: Arc<crate::relay_carrier::RelayHttpsCarrier>,
    ) -> Result<(), TunnelError> {
        assert_eq!(carrier.websocket_url(), "wss://localhost/remote/mesh-relay");
        let acceptor = self.acceptor.clone();
        let (mobile, server) = tokio::io::duplex(16 * 1024);
        self.runtime.spawn(async move {
            acceptor.serve(server, Ipv4Addr::LOCALHOST.into()).await;
        });
        self.runtime.spawn(async move {
            let (mut input, mut output) = tokio::io::split(mobile);
            let incoming = async {
                let mut bytes = [0; 4_096];
                while let Ok(count) = input.read(&mut bytes).await {
                    if count == 0
                        || carrier
                            .receive_ciphertext(bytes[..count].to_vec())
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                carrier.end_input().await;
            };
            let outgoing = async {
                while let Ok(bytes) = carrier.take_ciphertext().await {
                    if bytes.is_empty() || output.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {
                () = incoming => {}
                () = outgoing => {}
            }
            carrier.close();
        });
        Ok(())
    }
}

/// A direct path both peers can use. The fixture can cut and restore it without host routes.
struct DirectProxy {
    /// Endpoint placed in both peers' policy.
    address: SocketAddr,
    /// Pause forwarding while keeping the same endpoint.
    paused: Arc<AtomicBool>,
    /// The task that owns the socket.
    driver: JoinHandle<()>,
}

impl Drop for DirectProxy {
    /// Close the fixture socket even if an assertion ends the test.
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Put both direct paths through one disposable loopback socket.
async fn direct_proxy(a: u16, b: u16) -> DirectProxy {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = socket.local_addr().unwrap();
    let paused = Arc::new(AtomicBool::new(false));
    let filter = paused.clone();
    let driver = tokio::spawn(async move {
        let mut packet = [0; 2_048];
        while let Ok((size, from)) = socket.recv_from(&mut packet).await {
            if filter.load(Ordering::Acquire) {
                continue;
            }
            let other = if from.port() == a {
                b
            } else if from.port() == b {
                a
            } else {
                continue;
            };
            let _ = socket
                .send_to(&packet[..size], (Ipv4Addr::LOCALHOST, other))
                .await;
        }
    });
    DirectProxy {
        address,
        paused,
        driver,
    }
}

/// Build a policy in which the direct link can be cut without host routes.
fn snapshot_through_proxy(
    a: &PeerIdentity,
    b: &PeerIdentity,
    left: bool,
    endpoint: SocketAddr,
) -> Vec<u8> {
    let mut policy: serde_json::Value = serde_json::from_slice(&snapshot(
        a,
        b,
        left,
        "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
    ))
    .unwrap();
    let peer = if left { "2" } else { "1" };
    policy["upserted"][peer]["peer"]["endpoint"] = json!(endpoint);
    serde_json::to_vec(&policy).unwrap()
}

/// Wait for the mesh handshake that the relay carried to this device.
async fn wait_for_relay(session: &DeviceMeshSession) {
    tokio::time::timeout(WAIT, async {
        loop {
            if session.peer_paths().is_some_and(|peers| {
                peers.iter().any(|peer| {
                    peer.endpoint.as_deref() == Some("Relay via localhost")
                        && peer.handshake_age_secs.is_some()
                })
            }) {
                break;
            }
            // sleep: wait for the driver and packet worker to publish a real handshake.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

/// A live flow survives wake, a move to relay, control loss and replacement relay paths.
#[tokio::test]
async fn device_packet_flows_keep_their_relay_when_control_disconnects() {
    use infraternal_plugin_relay::relay::{Limits, Relay};

    let left_dir = FixtureDirectory::new();
    let right_dir = FixtureDirectory::new();
    let ca = FixtureAuthority::new();
    let (left_join, left_control) = ca.device();
    let (right_join, right_control) = ca.device();
    let relay = Relay::start(
        (Ipv4Addr::LOCALHOST, 0).into(),
        ca.relay(),
        Limits::default(),
        Arc::new(|_| true),
    )
    .unwrap();
    let platform = Arc::new(LocalRelayWebSocket {
        acceptor: relay.stream_acceptor(),
        runtime: tokio::runtime::Handle::current(),
    });
    let left = DeviceMeshSession::new(
        left_dir.0.clone(),
        Arc::new(Settings::default()),
        left_join,
        Arc::default(),
    )
    .unwrap();
    let right = DeviceMeshSession::new(
        right_dir.0.clone(),
        Arc::new(Settings::default()),
        right_join,
        Arc::default(),
    )
    .unwrap();
    left.set_relay_underlay(true);
    right.set_relay_underlay(true);
    left.start_relay(platform.clone()).unwrap();
    right.start_relay(platform).unwrap();
    let (a, a_worker) = Control::open(Arc::clone(&left), &left_control).await;
    let (b, b_worker) = Control::open(Arc::clone(&right), &right_control).await;
    let a_identity: PeerIdentity =
        serde_json::from_value(a.call(DeviceMeshAction::Identity, b"{}").await).unwrap();
    let b_identity: PeerIdentity =
        serde_json::from_value(b.call(DeviceMeshAction::Identity, b"{}").await).unwrap();
    let proxy = direct_proxy(a_identity.port, b_identity.port).await;
    for (control, local) in [(&a, true), (&b, false)] {
        assert_eq!(
            control
                .call(
                    DeviceMeshAction::Configure,
                    &snapshot_through_proxy(&a_identity, &b_identity, local, proxy.address)
                )
                .await["applied"],
            true
        );
        assert_eq!(
            control
                .call(
                    DeviceMeshAction::Relays,
                    br#"{"relays":[{"name":"localhost","port":443,"websocket":true}]}"#
                )
                .await["accepted"],
            true
        );
    }
    let a_flow = left.packet_flow().unwrap();
    let b_flow = right.packet_flow().unwrap();
    deliver(&a_flow, &b_flow, tcp(true, 0x02, 100, 0, b"")).await;
    deliver(&b_flow, &a_flow, tcp(false, 0x12, 200, 101, b"")).await;
    deliver(&a_flow, &b_flow, tcp(true, 0x10, 101, 201, b"")).await;

    // sleep: let the first one-shot decision keep the now-proven direct path.
    tokio::time::sleep(infraternal_mesh_node::relay_peers::GRACE + Duration::from_millis(100))
        .await;
    assert_eq!(relay.stats().hosts, 0);

    left.set_relay_underlay(false);
    left.set_relay_underlay(true);
    // sleep: give an idle but healthy direct path its full post-wake grace window.
    tokio::time::sleep(infraternal_mesh_node::relay_peers::GRACE + Duration::from_millis(100))
        .await;
    assert_eq!(
        relay.stats().hosts,
        0,
        "a healthy direct peer moved to the relay on wake"
    );

    let began = Instant::now();
    proxy.paused.store(true, Ordering::Release);
    left.set_relay_underlay(true);
    right.set_relay_underlay(true);
    tokio::join!(wait_for_relay(&left), wait_for_relay(&right));
    let ready = began.elapsed();
    deliver(
        &a_flow,
        &b_flow,
        tcp(true, 0x18, 101, 201, b"after path change"),
    )
    .await;

    left.set_relay_underlay(false);
    tokio::time::timeout(WAIT, async {
        while relay.stats().hosts != 1 {
            // sleep: wait for relay registration cleanup, with a bounded deadline.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    left.set_relay_underlay(true);
    tokio::join!(wait_for_relay(&left), wait_for_relay(&right));

    drop(a);
    a_worker.await.unwrap();
    deliver(
        &a_flow,
        &b_flow,
        tcp(true, 0x18, 118, 201, b"relayed after control ended"),
    )
    .await;
    let stats = relay.stats();
    assert_eq!(stats.hosts, 2);
    assert_eq!(stats.links, 1);
    assert!(stats.forwarded > 0);
    eprintln!(
        "device relay ready in {ready:?}, {} forwarded datagrams",
        stats.forwarded
    );

    let (a, a_worker) = Control::open(Arc::clone(&left), &left_control).await;
    let first_paths = left
        .relay_report
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .paths
        .clone();
    for control in [&a, &b] {
        assert_eq!(
            control
                .call(DeviceMeshAction::Relays, br#"{"relays":[]}"#)
                .await["accepted"],
            true
        );
    }
    tokio::time::timeout(WAIT, async {
        while left.relay_report.lock().unwrap().is_some()
            || right.relay_report.lock().unwrap().is_some()
            || relay.stats().hosts != 0
        {
            // sleep: wait for both old relay drivers to end.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for control in [&a, &b] {
        assert_eq!(
            control
                .call(
                    DeviceMeshAction::Relays,
                    br#"{"relays":[{"name":"localhost","port":443,"websocket":true}]}"#
                )
                .await["accepted"],
            true
        );
    }
    left.set_relay_underlay(true);
    right.set_relay_underlay(true);
    tokio::join!(wait_for_relay(&left), wait_for_relay(&right));
    let replacement = left
        .relay_report
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .paths
        .clone();
    assert!(!Arc::ptr_eq(&first_paths, &replacement));

    // A live answer to the new path needs the engine's original answer queue.
    proxy.paused.store(false, Ordering::Release);
    let peer =
        infraternal_mesh_node::relay_peers::label(infraternal_mesh_node::policy::model::NodeId(2));
    let answered = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            a_flow
                .submit_packets(vec![tcp(true, 0x18, 143, 201, b"probe return")])
                .await
                .unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(100), b_flow.take_packets()).await;
            if let Some((round_trip, _)) = replacement.direct(peer)
                && round_trip < infraternal_mesh_node::direct_probe::PROBE_LOST
            {
                eprintln!("direct probe after replacing relay paths: {round_trip:?}");
                break;
            }
            // sleep: traffic starts rounds, with a bound on the next probe.
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await;
    assert!(
        answered.is_ok(),
        "replacement relay paths must receive a fresh direct probe answer"
    );

    tokio::join!(left.shutdown(), right.shutdown());
    drop(a);
    drop(b);
    a_worker.await.unwrap();
    b_worker.await.unwrap();
    relay.close().await;
}
