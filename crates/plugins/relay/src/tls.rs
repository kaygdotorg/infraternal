//! Relay connection identities and transport settings on Quinn and rustls with AWS-LC (D176, D434).
//!
//! Both ends authenticate with certificates from the deployment CA: a relay
//! presents a relay leaf (server purpose, its DNS name and exactly one
//! `urn:infraternal:relay:<uuid>` SAN, D402 Q3), a node its enrolled host leaf
//! (client purpose, `urn:infraternal:host:<uuid>` SAN). Name and purpose checks
//! are never relaxed. The relay URI keeps the two server-purpose roles apart:
//! a node dialing a relay refuses a leaf without it (so the server's leg-B leaf
//! cannot pose as a relay), and leg B refuses a leaf with it (so a relay's key
//! cannot answer a dial meant for the server). A relay names a connected node
//! only by the verified leaf.

use crate::wire::HostId;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    sign::{CertifiedKey, SingleCertAndKey},
};
use std::{io, sync::Arc, time::Duration};

/// Relay connections negotiate only this protocol; leg-B connections use their own.
/// Version 2 names links by opaque pair tokens instead of host ids (D402 Q8); a version-1
/// build never reaches a version-2 relay, so neither misreads the other's requests.
pub const ALPN: &[u8] = b"infraternal-relay/2";

/// First bytes a client writes on its control stream: protocol version 2.
pub const HELLO: [u8; 4] = *b"IFR2";

/// Keep-alive interval. With [`IDLE`] it bounds how long a silent relay loss
/// goes unnoticed (#220 design: three seconds without authenticated receive).
pub const KEEP_ALIVE: Duration = Duration::from_secs(1);
/// A relay connection with no authenticated packet for this long is gone.
pub const IDLE: Duration = Duration::from_secs(3);

/// Largest UDP payload either end probes for: 1472 is the most a 1500-byte
/// IPv4 path carries, and discovery finds less on smaller paths. quinn keeps
/// 38 bytes of each packet for QUIC (flags, 8-byte connection id, worst-case
/// packet number and frame header, AEAD tag), so a full mesh-MTU `WireGuard`
/// packet (1380 + 32) plus the 4-byte link id needs a discovered payload of
/// at least 1454. A 1500-byte IPv6 path (1452) is two bytes short: such pairs
/// need a lower route MTU, which the low-MTU slice adds.
const MAX_UDP_PAYLOAD: u16 = 1472;
/// Node-side receive buffer. The node's relay reader drains it independently.
const CLIENT_DATAGRAM_RECEIVE: usize = 512 * 1024;
/// Node-side send buffer; callers retain the existing congestion allowance.
const CLIENT_DATAGRAM_SEND: usize = 256 * 1024;
/// Relay-side receive buffer. Its reader forwards promptly, but a TCP sender
/// inside the tunnel sends its window in bursts, and quinn drops the oldest
/// DATAGRAM when this buffer is full, unseen by the relay's counters. At 8 KiB
/// (five full packets) a relayed pair at a 34 ms round trip ran at 1.7 Mbit/s
/// against 270-570 Mbit/s direct (J1254, J536b's matrix): every burst lost its
/// tail and TCP never grew past about 8.5 KB in flight. 64 KiB took the same
/// pair to 67-77 Mbit/s; 256 KiB added nothing (46.7 Mbit/s in one run).
#[cfg(feature = "runtime")]
const SERVER_DATAGRAM_RECEIVE: usize = 64 * 1024;
/// Relay-side send ceiling. Shared queue budgets bound aggregate retained data.
#[cfg(feature = "runtime")]
const SERVER_DATAGRAM_SEND: usize = 128 * 1024;

/// One end's certificate chain and key, plus the deployment CA roots.
pub struct Credentials {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub roots: Vec<CertificateDer<'static>>,
}

impl Credentials {
    /// Build credentials from DER: one leaf certificate, its PKCS#8 key and the CA roots.
    /// Nothing is checked here; the TLS configuration refuses a pair that does not match.
    #[must_use]
    pub fn from_der(certificate: Vec<u8>, key_pkcs8: Vec<u8>, roots: Vec<Vec<u8>>) -> Self {
        Self {
            chain: vec![CertificateDer::from(certificate)],
            key: PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(key_pkcs8)),
            roots: roots.into_iter().map(CertificateDer::from).collect(),
        }
    }

    /// Build credentials from PEM: `identity` holds the leaf certificate followed by its
    /// PKCS#8 private key (the layout the server's leaf files use), `roots` the deployment
    /// CA certificates. The PEM text holding the key is not kept.
    /// # Errors
    /// Refuses unparsable PEM, a key that does not match the leaf, or no roots.
    #[cfg(feature = "runtime")]
    pub fn from_pem(identity: &str, roots: &[String]) -> io::Result<Self> {
        let leaf = openssl::x509::X509::from_pem(identity.as_bytes()).map_err(|_| denied())?;
        let key =
            openssl::pkey::PKey::private_key_from_pem(identity.as_bytes()).map_err(|_| denied())?;
        if !leaf.public_key().map_err(|_| denied())?.public_eq(&key) {
            return Err(denied());
        }
        let roots = roots
            .iter()
            .map(|root| {
                openssl::x509::X509::from_pem(root.as_bytes())
                    .and_then(|root| root.to_der())
                    .map(CertificateDer::from)
                    .map_err(|_| denied())
            })
            .collect::<io::Result<Vec<_>>>()?;
        if roots.is_empty() {
            return Err(denied());
        }
        Ok(Self {
            chain: vec![CertificateDer::from(leaf.to_der().map_err(|_| denied())?)],
            key: PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key.private_key_to_pkcs8().map_err(|_| denied())?,
            )),
            roots,
        })
    }
}

/// When a connected peer's verified leaf stops being valid, as Unix seconds.
#[must_use]
#[cfg(feature = "runtime")]
pub fn peer_not_after(connection: &quinn::Connection) -> Option<i64> {
    let chain = connection
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    leaf_not_after(chain.first()?.as_ref())
}

/// Read the expiry of an already verified host certificate, in Unix seconds.
#[cfg(feature = "runtime")]
pub(crate) fn leaf_not_after(der: &[u8]) -> Option<i64> {
    let leaf = openssl::x509::X509::from_der(der).ok()?;
    let epoch = openssl::asn1::Asn1Time::from_unix(0).ok()?;
    let difference = epoch.diff(leaf.not_after()).ok()?;
    i64::from(difference.days)
        .checked_mul(86_400)?
        .checked_add(i64::from(difference.secs))
}

/// A relay client's certificate and signer, with the roots it trusts for relay leaves.
pub struct ClientCredentials {
    identity: CertifiedKey,
    roots: Vec<CertificateDer<'static>>,
}

impl ClientCredentials {
    /// Use an existing signing key, including a device key that cannot be exported.
    ///
    /// # Errors
    /// Returns an error for empty roots, an empty chain, an unreadable leaf, or a key mismatch.
    pub fn with_signer(
        identity: CertifiedKey,
        roots: Vec<CertificateDer<'static>>,
    ) -> io::Result<Self> {
        if roots.is_empty() {
            return Err(denied());
        }
        match identity.keys_match() {
            Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
                Ok(Self { identity, roots })
            }
            Err(_) => Err(denied()),
        }
    }
}

impl TryFrom<Credentials> for ClientCredentials {
    type Error = io::Error;

    /// Build a signer for a host's exported private key.
    fn try_from(credentials: Credentials) -> io::Result<Self> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let identity = CertifiedKey::from_der(credentials.chain, credentials.key, &provider)
            .map_err(|_| denied())?;
        Ok(Self {
            identity,
            roots: credentials.roots,
        })
    }
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "relay identity refused")
}

fn roots(certificates: &[CertificateDer<'static>]) -> io::Result<Arc<rustls::RootCertStore>> {
    if certificates.is_empty() || certificates.len() > 16 {
        return Err(denied());
    }
    let mut roots = rustls::RootCertStore::empty();
    for certificate in certificates {
        roots.add(certificate.clone()).map_err(|_| denied())?;
    }
    Ok(Arc::new(roots))
}

fn transport(
    incoming_streams: u32,
    datagram_receive: usize,
    datagram_send: usize,
) -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config
        .datagram_receive_buffer_size(Some(datagram_receive))
        .datagram_send_buffer_size(datagram_send)
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            u32::try_from(IDLE.as_millis()).unwrap_or(3_000),
        ))))
        // One control stream per connection; datagrams carry everything else.
        .max_concurrent_bidi_streams(incoming_streams.into())
        .max_concurrent_uni_streams(0_u32.into())
        .stream_receive_window(4_096_u32.into())
        .receive_window(8_192_u32.into())
        .send_window(65_536);
    let mut discovery = quinn::MtuDiscoveryConfig::default();
    discovery.upper_bound(MAX_UDP_PAYLOAD);
    config.mtu_discovery_config(Some(discovery));
    config.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    Arc::new(config)
}

/// Relay side: require a client certificate from the deployment CA.
/// # Errors
/// Refuses invalid roots or identity.
#[cfg(feature = "runtime")]
pub fn server_config(credentials: Credentials) -> io::Result<quinn::ServerConfig> {
    quic_server_config(stream_server_config(credentials)?)
}

/// Add QUIC's transport policy to the shared TLS configuration.
#[cfg(feature = "runtime")]
pub(crate) fn quic_server_config(tls: rustls::ServerConfig) -> io::Result<quinn::ServerConfig> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|_| denied())?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport(1, SERVER_DATAGRAM_RECEIVE, SERVER_DATAGRAM_SEND));
    Ok(config)
}

/// Build the mutual TLS configuration shared by both relay listeners.
#[cfg(feature = "runtime")]
pub(crate) fn stream_server_config(credentials: Credentials) -> io::Result<rustls::ServerConfig> {
    let provider = infraternal_plugin_api::tls_hybrid::provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots(&credentials.roots)?,
        provider.clone(),
    )
    .build()
    .map_err(|_| denied())?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| denied())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(credentials.chain, credentials.key)
        .map_err(|_| denied())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    Ok(tls)
}

/// The URI SAN prefix every relay leaf carries, followed by the relay's UUID.
pub const RELAY_URI: &str = "urn:infraternal:relay:";

/// Whether a leaf's DER carries exactly one relay URI SAN (see [`RELAY_URI`]).
/// An unparsable certificate is not a relay leaf.
#[must_use]
pub fn is_relay_leaf(leaf: &[u8]) -> bool {
    relay_id(leaf).is_some()
}

/// The relay's UUID from the one relay URI SAN in its leaf's DER, or `None` when the leaf
/// does not parse or carries no relay URI, or more than one.
#[must_use]
pub fn relay_id(leaf: &[u8]) -> Option<HostId> {
    let der = CertificateDer::from(leaf);
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    let mut ids = cert
        .valid_uri_names()
        .filter_map(|uri| uri.strip_prefix(RELAY_URI).and_then(HostId::parse));
    let id = ids.next()?;
    ids.next().is_none().then_some(id)
}

/// The deployment CA's own server verification (chain, purpose, name, expiry), then the
/// relay URI: a relay connection accepts only a relay leaf.
#[derive(Debug)]
struct RelayVerifier(Arc<rustls::client::WebPkiServerVerifier>);

impl ServerCertVerifier for RelayVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.0.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if is_relay_leaf(end_entity.as_ref()) {
            Ok(verified)
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// Node side: present the host leaf and verify the relay's name, purpose and relay URI.
/// # Errors
/// Refuses invalid roots or identity.
pub fn client_config(credentials: Credentials) -> io::Result<quinn::ClientConfig> {
    client_config_with_signer(credentials.try_into()?)
}

/// Build a QUIC relay dial configuration using a host or device signer.
///
/// # Errors
/// Refuses invalid deployment roots or transport settings.
pub fn client_config_with_signer(
    credentials: ClientCredentials,
) -> io::Result<quinn::ClientConfig> {
    let tls = stream_client_config(credentials)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|_| denied())?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport(0, CLIENT_DATAGRAM_RECEIVE, CLIENT_DATAGRAM_SEND));
    Ok(config)
}

/// Build the host identity and relay verifier shared by both relay dials.
pub(crate) fn stream_client_config(
    credentials: ClientCredentials,
) -> io::Result<rustls::ClientConfig> {
    let provider = infraternal_plugin_api::tls_hybrid::provider();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        roots(&credentials.roots)?,
        provider.clone(),
    )
    .build()
    .map_err(|_| denied())?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| denied())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RelayVerifier(verifier)))
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(credentials.identity)));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    // Link requests change relay state; never send them as replayable 0-RTT.
    tls.enable_early_data = false;
    Ok(tls)
}

/// The host named by a connected client's verified leaf. A leaf with no host
/// URI, or with more than one, names nobody.
#[must_use]
#[cfg(feature = "runtime")]
pub fn peer_host(connection: &quinn::Connection) -> Option<HostId> {
    let chain = connection
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    leaf_host(chain.first()?.as_ref())
}

/// Extract the sole host identity from an already verified leaf.
#[cfg(feature = "runtime")]
pub(crate) fn leaf_host(der: &[u8]) -> Option<HostId> {
    let leaf = openssl::x509::X509::from_der(der).ok()?;
    let mut hosts = leaf
        .subject_alt_names()?
        .iter()
        .filter_map(|name| name.uri().and_then(HostId::from_uri))
        .collect::<Vec<_>>();
    (hosts.len() == 1).then(|| hosts.pop()).flatten()
}

/// Exercises the policy at the stream configuration shared by QUIC and TCP.
#[cfg(all(test, feature = "test-support"))]
mod hybrid_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::testing::{Authority, Purpose};

    /// Both relay peers offer exactly the hybrid group.
    #[test]
    fn relay_tls_requires_the_hybrid_in_both_directions() {
        let mut ca = Authority::new();
        let server = stream_server_config(ca.issue(Purpose::Relay("localhost"))).unwrap();
        let client = stream_client_config(
            ca.issue(Purpose::Host(
                HostId::parse("00000000-0000-0000-0000-000000000001").unwrap(),
            ))
            .try_into()
            .unwrap(),
        )
        .unwrap();
        for provider in [server.crypto_provider(), client.crypto_provider()] {
            assert_eq!(
                provider
                    .kx_groups
                    .iter()
                    .map(|group| group.name())
                    .collect::<Vec<_>>(),
                [rustls::NamedGroup::X25519MLKEM768],
            );
        }
    }

    /// Try the real relay TLS settings against an authenticated peer on each side.
    #[tokio::test]
    async fn relay_handshake_rejects_classical_fallback() {
        let mut ca = Authority::new();
        let host = HostId::parse("00000000-0000-0000-0000-000000000001").unwrap();
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519);
        let classical = Arc::new(classical);
        for side in [None, Some("server"), Some("client")] {
            let server = ca.issue(Purpose::Relay("localhost"));
            let client = ca.issue(Purpose::Host(host));
            let server = if side == Some("server") {
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    roots(&server.roots).unwrap(),
                    classical.clone(),
                )
                .build()
                .unwrap();
                let mut tls = rustls::ServerConfig::builder_with_provider(classical.clone())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(server.chain, server.key)
                    .unwrap();
                tls.alpn_protocols = vec![ALPN.to_vec()];
                tls
            } else {
                stream_server_config(server).unwrap()
            };
            let client = if side == Some("client") {
                let mut tls = rustls::ClientConfig::builder_with_provider(classical.clone())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_root_certificates(roots(&client.roots).unwrap())
                    .with_client_auth_cert(client.chain, client.key)
                    .unwrap();
                tls.alpn_protocols = vec![ALPN.to_vec()];
                tls
            } else {
                stream_client_config(client.try_into().unwrap()).unwrap()
            };
            let (near, far) = tokio::io::duplex(16 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
            let (accept, dial) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(
                    acceptor.accept(near),
                    connector.connect(ServerName::try_from("localhost").unwrap(), far),
                )
            })
            .await
            .unwrap();
            if side.is_some() {
                assert!(
                    accept.is_err() && dial.is_err(),
                    "relay admitted a classical-only {side:?}"
                );
            } else {
                let client = dial.unwrap();
                let server = accept.unwrap();
                let group = rustls::NamedGroup::X25519MLKEM768;
                assert_eq!(
                    client
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    group
                );
                assert_eq!(
                    server
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    group
                );
            }
        }
    }
}
