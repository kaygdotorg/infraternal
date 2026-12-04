//! Pins the proxy node's TLS key before a program sends standing proof (D415).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(any(test, target_os = "linux"))]
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509NameBuilder, extension::SubjectAlternativeName},
};
use openssl::{
    error::ErrorStack,
    pkey::{HasPublic, PKeyRef},
    x509::X509,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::TcpStream;
#[cfg(any(test, target_os = "linux"))]
use tokio_rustls::TlsAcceptor;
use tokio_rustls::{TlsConnector, client::TlsStream};

/// Parse a canonical SHA-256 public-key fingerprint from an approved grant.
#[must_use]
pub fn parse_pin(value: &str) -> Option<[u8; 32]> {
    if value.len() != 43 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(value).ok()?.try_into().ok()
}

/// Hash the TLS subject public key independently of certificate renewal.
fn digest(key: &PKeyRef<impl HasPublic>) -> Result<[u8; 32], ErrorStack> {
    Ok(openssl::sha::sha256(&key.public_key_to_der()?))
}

/// Create the role's persistent private key.
///
/// # Errors
/// Returns an error if the operating system or TLS library cannot generate a key.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn new_key() -> Result<PKey<Private>, ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    PKey::from_ec_key(EcKey::generate(&group)?)
}

/// Build a TLS certificate from the role's existing persistent private key.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn certificate(key: &PKeyRef<Private>, name: &str) -> Result<X509, ErrorStack> {
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_text("CN", name)?;
    let subject = subject.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(128, openssl::bn::MsbOption::ONE, false)?;
    let serial = serial.to_asn1_integer()?;
    cert.set_serial_number(&serial)?;
    cert.set_issuer_name(&subject)?;
    cert.set_subject_name(&subject)?;
    cert.set_pubkey(key)?;
    let from = Asn1Time::days_from_now(0)?;
    let until = Asn1Time::days_from_now(3650)?;
    cert.set_not_before(&from)?;
    cert.set_not_after(&until)?;
    let alternative = SubjectAlternativeName::new()
        .dns(name)
        .build(&cert.x509v3_context(None, None))?;
    cert.append_extension(alternative)?;
    cert.sign(key, MessageDigest::sha256())?;
    Ok(cert.build())
}

/// Restrict product hops to the D434 hybrid group.
fn mesh_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    Arc::new(provider)
}

/// Configure the proxy's TLS server explicitly with AWS-LC and the D434 hybrid group.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn server(key: &PKeyRef<Private>, cert: &X509) -> io::Result<TlsAcceptor> {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let certificate = CertificateDer::from(cert.to_der().map_err(io::Error::other)?);
    let secret = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        key.private_key_to_pkcs8().map_err(io::Error::other)?,
    ));
    let config = rustls::ServerConfig::builder_with_provider(mesh_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], secret)
        .map_err(io::Error::other)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Build the listener and report its public key fingerprint over the node channel.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn acceptor(key: &PKeyRef<Private>) -> io::Result<(TlsAcceptor, String)> {
    let cert = certificate(key, "credential-proxy").map_err(io::Error::other)?;
    let pin = digest(key).map_err(io::Error::other)?;
    Ok((server(key, &cert)?, URL_SAFE_NO_PAD.encode(pin)))
}

/// Use AWS-LC to validate upstream TLS with the proxy machine's protected trust roots.
pub(crate) fn upstream(roots: rustls::RootCertStore) -> Result<TlsConnector, Error> {
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// The grant pins the end-entity key. AWS-LC still verifies handshake key possession.
#[derive(Debug)]
struct PinnedCertificate {
    /// SHA-256 of the public key in the approved grant.
    pin: [u8; 32],
    /// Algorithm mapping for TLS handshake signatures.
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertificate {
    /// Compare the leaf's key with the approved proxy identity.
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let key = X509::from_der(certificate.as_ref())
            .and_then(|cert| cert.public_key())
            .and_then(|key| digest(&key));
        if key.is_ok_and(|key| openssl::memcmp::eq(&key, &self.pin)) {
            return Ok(ServerCertVerified::assertion());
        }
        Err(Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ))
    }

    /// Use the provider's certificate signature checking at the TLS boundary.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// Verify the peer owns the approved key during the handshake.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// Publish the provider's supported signature schemes.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verify the grant's proxy key in the TLS handshake before any proof can be written.
///
/// # Errors
/// Refuses an unreachable socket or a peer whose TLS key differs from the approved pin.
pub async fn connect(address: SocketAddr, pin: [u8; 32]) -> io::Result<TlsStream<TcpStream>> {
    let provider = mesh_provider();
    let verifier = Arc::new(PinnedCertificate {
        pin,
        provider: Arc::clone(&provider),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let socket = TcpStream::connect(address).await?;
    let name = ServerName::IpAddress(address.ip().into());
    TlsConnector::from(Arc::new(config))
        .connect_with(name, socket, |connection| {
            connection.enable_receive_buffer_wiping();
        })
        .await
        .map_err(|_| io::ErrorKind::PermissionDenied.into())
}

/// Test pinned transport without creating or sending any private program proof.
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncReadExt as _, net::TcpListener};

    /// A client with the wrong pin does not get a writable application stream.
    #[tokio::test]
    async fn grant_tls_identity_is_checked_before_application_data() {
        let (tls, pin) = acceptor(&new_key().unwrap()).unwrap();
        let pin = parse_pin(&pin).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(mut stream) = tls.accept(socket).await {
                let mut byte = [0];
                assert!(!matches!(stream.read(&mut byte).await, Ok(1)));
            }
            let (socket, _) = listener.accept().await.unwrap();
            tls.accept(socket).await.unwrap();
        });
        let mut different = pin;
        different[0] ^= 1;
        assert!(matches!(connect(address, different).await, Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied));
        let stream = connect(address, pin).await.unwrap();
        assert_eq!(
            stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        server.await.unwrap();
    }

    /// Neither end of the controlled hop offers a classical-only group.
    #[test]
    fn mesh_tls_has_no_classical_fallback() {
        let groups = mesh_provider();
        assert_eq!(groups.kx_groups.len(), 1);
        assert_eq!(
            groups.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
