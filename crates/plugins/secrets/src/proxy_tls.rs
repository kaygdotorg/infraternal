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
    ssl::SslAcceptor,
    x509::{X509, X509NameBuilder},
};
use openssl::{
    error::ErrorStack,
    pkey::{HasPublic, PKeyRef},
    ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion},
};
use std::{io, net::SocketAddr, pin::Pin};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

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

/// Build a TLS listener and the key fingerprint reported over the node channel.
///
/// # Errors
/// Returns an error if the TLS configuration or certificate cannot be built.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn acceptor(key: &PKeyRef<Private>) -> Result<(SslAcceptor, String), ErrorStack> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "infraternal credential proxy")?;
    let name = name.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(128, openssl::bn::MsbOption::ONE, false)?;
    let serial = serial.to_asn1_integer()?;
    cert.set_serial_number(&serial)?;
    cert.set_issuer_name(&name)?;
    cert.set_subject_name(&name)?;
    cert.set_pubkey(key)?;
    let from = Asn1Time::days_from_now(0)?;
    let until = Asn1Time::days_from_now(3650)?;
    cert.set_not_before(&from)?;
    cert.set_not_after(&until)?;
    cert.sign(key, MessageDigest::sha256())?;
    let mut tls = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())?;
    tls.set_certificate(&cert.build())?;
    tls.set_private_key(key)?;
    tls.check_private_key()?;
    Ok((tls.build(), URL_SAFE_NO_PAD.encode(digest(key)?)))
}

/// Verify the grant's proxy key in the TLS handshake, before returning a writable stream.
///
/// # Errors
/// Refuses an unreachable socket or a peer whose TLS key differs from the approved pin.
pub async fn connect(address: SocketAddr, pin: [u8; 32]) -> io::Result<SslStream<TcpStream>> {
    let tls_error = |_| io::Error::from(io::ErrorKind::PermissionDenied);
    let mut tls = SslConnector::builder(SslMethod::tls_client()).map_err(tls_error)?;
    tls.set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(tls_error)?;
    // Trust the end-entity key in the app grant. The certificate is self-signed.
    tls.set_verify_callback(SslVerifyMode::PEER, move |_, context| {
        context.error_depth() == 0
            && context
                .current_cert()
                .and_then(|cert| cert.public_key().ok())
                .and_then(|key| digest(&key).ok())
                .is_some_and(|actual| openssl::memcmp::eq(&actual, &pin))
    });
    let mut config = tls.build().configure().map_err(tls_error)?;
    config.set_verify_hostname(false);
    config.set_use_server_name_indication(false);
    let ssl = config.into_ssl("proxy").map_err(tls_error)?;
    let socket = TcpStream::connect(address).await?;
    let mut stream = SslStream::new(ssl, socket).map_err(tls_error)?;
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
    Ok(stream)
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
            let ssl = openssl::ssl::Ssl::new(tls.context()).unwrap();
            let mut stream = SslStream::new(ssl, socket).unwrap();
            if Pin::new(&mut stream).accept().await.is_ok() {
                let mut byte = [0];
                assert!(!matches!(stream.read(&mut byte).await, Ok(1)));
            }
            let (socket, _) = listener.accept().await.unwrap();
            let ssl = openssl::ssl::Ssl::new(tls.context()).unwrap();
            let mut stream = SslStream::new(ssl, socket).unwrap();
            Pin::new(&mut stream).accept().await.unwrap();
        });
        let mut different = pin;
        different[0] ^= 1;
        assert!(matches!(connect(address, different).await, Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied));
        assert!(connect(address, pin).await.is_ok());
        server.await.unwrap();
    }
}
