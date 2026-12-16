//! Public-origin HTTPS can fall back to a classical key exchange (D434).
//!
//! This policy applies to the public origin, which may terminate TLS in a reverse
//! proxy. Private mesh links keep their separate hybrid-only policy.

use rustls::{
    ClientConfig, ClientConnection, NamedGroup, SupportedProtocolVersion,
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use std::{io, sync::Arc};
use tokio::net::TcpStream;

/// The verified connector configured for the public origin.
pub type Connector = tokio_rustls::TlsConnector;

/// The shared stream for clients that speak HTTP to the public origin.
pub type Stream = tokio_rustls::client::TlsStream<TcpStream>;

/// Public HTTP requests other than the agent carrier already require TLS 1.3.
static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Build a connector that verifies one public-origin pin, including an exact leaf.
/// # Errors
/// Returns an error if the pin cannot be parsed or the TLS policy cannot be built.
pub fn pinned(root: CertificateDer<'static>, allow_tls12: bool) -> io::Result<Connector> {
    let (provider, versions) = policy(allow_tls12);
    let verifier = Arc::new(PinnedServer::new(root, provider.clone())?);
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(http_connector(config))
}

/// Build a connector with the first protected operating-system bundle and explicit extra roots.
/// # Errors
/// Returns an error for an unreadable bundle, malformed roots or an unsupported TLS policy.
pub fn public(
    extra_roots: impl IntoIterator<Item = CertificateDer<'static>>,
    allow_tls12: bool,
) -> io::Result<Connector> {
    let mut roots = system_roots()?;
    for root in extra_roots {
        roots.add(root).map_err(io::Error::other)?;
    }
    let (provider, versions) = policy(allow_tls12);
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(http_connector(config))
}

/// Trust only the first protected system bundle, with no environment overrides.
///
/// A test-only `test-trust-anchor` build also trusts the anchor file that
/// `tls_roots` names (#795). A named file that is unreadable, empty or not PEM
/// returns an empty store, so nothing verifies: the same fail-closed rule as
/// the OpenSSL store.
fn system_roots() -> io::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(anchor) = infraternal_plugin_api::tls_roots::test_trust_anchor_file() {
        let Some(anchors) = CertificateDer::pem_file_iter(&anchor)
            .ok()
            .and_then(|certificates| certificates.collect::<Result<Vec<_>, _>>().ok())
            .filter(|certificates| !certificates.is_empty())
        else {
            return Ok(roots);
        };
        for root in anchors {
            roots.add(root).map_err(io::Error::other)?;
        }
    }
    if let Some(bundle) = infraternal_plugin_api::tls_roots::first_present() {
        for root in CertificateDer::pem_file_iter(bundle).map_err(io::Error::other)? {
            roots
                .add(root.map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        }
    }
    Ok(roots)
}

/// The hybrid goes first in TLS 1.3. The WebSocket carrier can also use TLS 1.2.
fn policy(
    allow_tls12: bool,
) -> (
    Arc<rustls::crypto::CryptoProvider>,
    &'static [&'static SupportedProtocolVersion],
) {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .sort_by_key(|group| group.name() != NamedGroup::X25519MLKEM768);
    let versions = if allow_tls12 {
        rustls::ALL_VERSIONS
    } else {
        TLS13_ONLY
    };
    (Arc::new(provider), versions)
}

/// Public requests and WebSocket upgrades both use HTTP/1.1.
fn http_connector(mut config: ClientConfig) -> Connector {
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Connector::from(Arc::new(config))
}

/// Complete verified TLS on the caller's already-connected socket.
/// # Errors
/// Returns an error for an invalid name or failed handshake.
pub async fn connect(connector: &Connector, host: &str, socket: TcpStream) -> io::Result<Stream> {
    let host = host.trim_matches(['[', ']']);
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    connector.connect(name, socket).await
}

/// What a TLS handshake that [`connect`] refused ran into, so a caller can tell a person what
/// answered at the address instead of only that TLS failed (#1123).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeProblem {
    /// The certificate is valid, but for another name: another service, or a proxy that ends
    /// TLS itself, answered.
    WrongName,
    /// The certificate's issuer is not one this computer trusts.
    UntrustedIssuer,
    /// The certificate has expired or is not valid yet.
    OutOfDate,
    /// What answered doesn't speak TLS, such as plain HTTP on an HTTPS port.
    NotTls,
    /// The other end closed the connection during the handshake.
    Closed,
    /// Any other refusal.
    Other,
}

/// Classify the error [`connect`] returned. The TLS adapter wraps the TLS library's error in
/// the `io::Error` it returns, so this reads it back; an error without one is a socket error.
#[must_use]
pub fn handshake_problem(error: &io::Error) -> HandshakeProblem {
    use rustls::{CertificateError as Certificate, Error};
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
    {
        Some(Error::InvalidCertificate(
            Certificate::NotValidForName | Certificate::NotValidForNameContext { .. },
        )) => HandshakeProblem::WrongName,
        Some(Error::InvalidCertificate(Certificate::UnknownIssuer)) => {
            HandshakeProblem::UntrustedIssuer
        }
        Some(Error::InvalidCertificate(
            Certificate::Expired
            | Certificate::ExpiredContext { .. }
            | Certificate::NotValidYet
            | Certificate::NotValidYetContext { .. },
        )) => HandshakeProblem::OutOfDate,
        Some(Error::InvalidMessage(_) | Error::PeerSentOversizedRecord) => HandshakeProblem::NotTls,
        None if matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ) =>
        {
            HandshakeProblem::Closed
        }
        _ => HandshakeProblem::Other,
    }
}

/// Describe a verified connection that did not negotiate the required hybrid.
#[must_use]
pub fn notice(connection: &ClientConnection) -> Option<&'static str> {
    (connection
        .negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name)
        != Some(NamedGroup::X25519MLKEM768))
    .then_some(infraternal_plugin_api::server_path::NOT_POST_QUANTUM)
}

/// Trusts the join's HTTPS server through one pinned certificate.
///
/// The pin is either an issuer (the invitation's CA, or a self-signed HTTPS
/// certificate), checked as a trust anchor by rustls's own verifier, or the
/// server's exact HTTPS leaf, which can be pinned independently of its
/// issuer. An exact pin still has to match the name, validity dates and
/// server certificate purpose. The handshake signature is always verified
/// against the presented certificate's key.
#[derive(Debug)]
struct PinnedServer {
    /// The pinned certificate, as the invitation carried it.
    pinned: CertificateDer<'static>,
    /// rustls's verifier with the pin as its only trust anchor.
    anchored: Arc<rustls::client::WebPkiServerVerifier>,
    /// The signature algorithms for the handshake signature.
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl PinnedServer {
    /// A verifier that trusts `pinned` only.
    /// # Errors
    /// Returns an error when the pin cannot serve as a trust anchor.
    fn new(
        pinned: CertificateDer<'static>,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> io::Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pinned.clone()).map_err(io::Error::other)?;
        let algorithms = provider.signature_verification_algorithms;
        let anchored =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(io::Error::other)?;
        Ok(Self {
            pinned,
            anchored,
            algorithms,
        })
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let anchored = self.anchored.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        // WebPKI checks the leaf's validity, purpose and extensions before
        // it looks for the issuer. An exact pin replaces only that issuer.
        if !matches!(
            anchored,
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ) || end_entity.as_ref() != self.pinned.as_ref()
        {
            return anchored;
        }
        // The exact pinned leaf: name and dates still hold.
        let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_name(&parsed, server_name)?;
        let (not_before, not_after) =
            crate::server_leaf_floor::validity_seconds(end_entity.as_ref()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now < not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now > not_after {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    //! Public HTTPS uses the protected host bundle for system trust.

    /// Hosted actions and host removal share the protected system bundle.
    #[test]
    fn loads_the_host_ca_bundle() {
        if infraternal_plugin_api::tls_roots::first_present().is_some() {
            assert!(!super::system_roots().unwrap().is_empty());
        }
    }

    /// Each refusal the TLS adapter returns reads as what answered (#1123); the adapter
    /// wraps the TLS error as `InvalidData`, which this builds the same way.
    #[test]
    fn a_handshake_refusal_names_what_answered() {
        use super::{HandshakeProblem, handshake_problem};
        use rustls::{CertificateError, Error};
        use std::io;
        let wrapped = |error: Error| io::Error::new(io::ErrorKind::InvalidData, error);
        for (error, expected) in [
            (
                Error::InvalidCertificate(CertificateError::NotValidForName),
                HandshakeProblem::WrongName,
            ),
            (
                Error::InvalidCertificate(CertificateError::UnknownIssuer),
                HandshakeProblem::UntrustedIssuer,
            ),
            (
                Error::InvalidCertificate(CertificateError::Expired),
                HandshakeProblem::OutOfDate,
            ),
            (
                Error::InvalidCertificate(CertificateError::NotValidYet),
                HandshakeProblem::OutOfDate,
            ),
            (Error::PeerSentOversizedRecord, HandshakeProblem::NotTls),
            (
                Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType),
                HandshakeProblem::NotTls,
            ),
            (Error::DecryptError, HandshakeProblem::Other),
        ] {
            assert_eq!(
                handshake_problem(&wrapped(error.clone())),
                expected,
                "{error:?}"
            );
        }
        assert_eq!(
            handshake_problem(&io::Error::from(io::ErrorKind::UnexpectedEof)),
            HandshakeProblem::Closed
        );
        assert_eq!(
            handshake_problem(&io::Error::from(io::ErrorKind::ConnectionReset)),
            HandshakeProblem::Closed
        );
        assert_eq!(
            handshake_problem(&io::Error::other("bad name")),
            HandshakeProblem::Other
        );
    }
}
