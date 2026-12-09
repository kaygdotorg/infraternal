//! Configures standalone HTTPS socket admission for interactive terminal traffic [41][130], #78.

use crate::send_queue::SocketAdmission;
use axum_server::tls_openssl::{OpenSSLAcceptor, OpenSSLConfig};
use std::path::Path;

/// Load the operator's `--tls-cert` and `--tls-key` for the standalone HTTPS listener.
///
/// The certificate file is read as a whole chain: the leaf first, then every
/// intermediate the issuer handed out (a `fullchain.pem`). All of them are sent
/// in the handshake. Browsers and the macOS system tools can fill in a missing
/// intermediate by themselves, but `infraternal up` verifies with OpenSSL and the
/// fixed system roots, which only works when the server sends the intermediates.
/// With only the leaf, a Mac's join stopped at "Couldn't reach the server over
/// HTTPS" (#799).
pub(crate) fn config_from_files(
    certificate: &Path,
    private_key: &Path,
) -> Result<OpenSSLConfig, openssl::ssl::Error> {
    OpenSSLConfig::from_pem_chain_file(certificate, private_key)
}

/// Keep the standalone listener and memory-only integration fixtures on the same acceptor.
pub(crate) fn acceptor(config: OpenSSLConfig) -> OpenSSLAcceptor<SocketAdmission> {
    // Ack and Output are separate small writes. Nagle would couple a glyph
    // to the browser TCP delayed-Ack timer even on a local connection. The
    // unsent-data bound keeps video and floods out of the kernel's buffer.
    OpenSSLAcceptor::new(config).acceptor(SocketAdmission)
}

#[cfg(test)]
pub(crate) mod tests {
    //! Tests `TCP_NODELAY` on a real accepted TLS socket, before any HTTP application bytes,
    //! and that a `--tls-cert` chain file reaches the client whole.
    use super::*;
    use axum_server::accept::Accept;
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        ssl::{SslConnector, SslMethod, SslVerifyMode},
        x509::{
            X509, X509NameBuilder,
            extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
            store::X509StoreBuilder,
        },
    };
    use tokio::net::TcpStream;

    /// Check the production TLS acceptor before sending any HTTP request.
    #[tokio::test]
    async fn standalone_https_disables_nagle_before_application_bytes() {
        assert_nodelay_with(acceptor).await;
    }

    /// Reuse the same real socket assertion for provisioning fixtures.
    pub(crate) async fn assert_nodelay_with<F, A>(build: F)
    where
        F: FnOnce(OpenSSLConfig) -> A,
        A: Accept<TcpStream, (), Stream = tokio_openssl::SslStream<TcpStream>>,
    {
        let key = PKey::generate_ed25519().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        cert.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
        cert.append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
            .unwrap();
        cert.append_extension(
            SubjectAlternativeName::new()
                .dns("localhost")
                .build(&cert.x509v3_context(None, None))
                .unwrap(),
        )
        .unwrap();
        cert.sign(&key, MessageDigest::null()).unwrap();
        let cert = cert.build();
        let config =
            OpenSSLConfig::from_der(&cert.to_der().unwrap(), &key.private_key_to_der().unwrap())
                .unwrap();
        let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
        let mut trust = X509StoreBuilder::new().unwrap();
        trust.add_cert(cert).unwrap();
        client.set_cert_store(trust.build());
        client.set_verify(SslVerifyMode::PEER);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let ssl = client
                .build()
                .configure()
                .unwrap()
                .into_ssl("localhost")
                .unwrap();
            let socket = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut stream = tokio_openssl::SslStream::new(ssl, socket).unwrap();
            std::pin::Pin::new(&mut stream).connect().await.unwrap();
            stream
        });
        let (socket, _) = listener.accept().await.unwrap();
        let (stream, _) = build(config).accept(socket, ()).await.unwrap();
        assert!(
            stream.get_ref().nodelay().unwrap(),
            "standalone HTTPS retains Nagle on terminal traffic"
        );
        peer.await.unwrap();
    }

    /// One certificate for the chain test: a CA when `ca`, else a server leaf for `localhost`.
    fn issue(
        subject: &str,
        key: &PKey<openssl::pkey::Private>,
        issuer: Option<(&X509, &PKey<openssl::pkey::Private>)>,
        ca: bool,
        serial: u32,
    ) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", subject).unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(issuer.map_or(&name, |(parent, _)| parent.subject_name()))
            .unwrap();
        cert.set_pubkey(key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        if ca {
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
                .unwrap();
        } else {
            cert.append_extension(BasicConstraints::new().critical().build().unwrap())
                .unwrap();
            cert.append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
                .unwrap();
            let san = SubjectAlternativeName::new()
                .dns("localhost")
                .build(&cert.x509v3_context(issuer.map(|(parent, _)| &**parent), None))
                .unwrap();
            cert.append_extension(san).unwrap();
        }
        cert.sign(
            issuer.map_or(key, |(_, parent_key)| parent_key),
            MessageDigest::sha256(),
        )
        .unwrap();
        cert.build()
    }

    /// A client that trusts only the root accepts a server whose `--tls-cert`
    /// holds the leaf and its intermediate: both are sent (#799). Loading only
    /// the leaf fails this handshake with "unable to get local issuer certificate".
    #[tokio::test]
    async fn standalone_https_sends_the_whole_certificate_chain() {
        let p256 = || {
            let group =
                openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
            PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap()
        };
        let (root_key, middle_key, leaf_key) = (p256(), p256(), p256());
        let root = issue("chain test root", &root_key, None, true, 1);
        let middle = issue(
            "chain test intermediate",
            &middle_key,
            Some((&root, &root_key)),
            true,
            2,
        );
        let leaf = issue(
            "localhost",
            &leaf_key,
            Some((&middle, &middle_key)),
            false,
            3,
        );

        let folder = std::env::temp_dir().join(format!(
            "infraternal-server-tls-chain-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&folder).unwrap();
        let chain = folder.join("fullchain.pem");
        let key = folder.join("key.pem");
        let mut pem = leaf.to_pem().unwrap();
        pem.extend(middle.to_pem().unwrap());
        std::fs::write(&chain, pem).unwrap();
        std::fs::write(&key, leaf_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let config = config_from_files(&chain, &key).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();

        let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
        let mut trust = X509StoreBuilder::new().unwrap();
        trust.add_cert(root).unwrap();
        client.set_cert_store(trust.build());
        client.set_verify(SslVerifyMode::PEER);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let ssl = client
                .build()
                .configure()
                .unwrap()
                .into_ssl("localhost")
                .unwrap();
            let socket = TcpStream::connect(address).await.unwrap();
            let mut stream = tokio_openssl::SslStream::new(ssl, socket).unwrap();
            std::pin::Pin::new(&mut stream).connect().await.map(|()| {
                stream
                    .ssl()
                    .peer_cert_chain()
                    .map_or(0, openssl::stack::StackRef::len)
            })
        });
        let (socket, _) = listener.accept().await.unwrap();
        let accepted = acceptor(config).accept(socket, ()).await;
        let sent = peer
            .await
            .unwrap()
            .expect("a root-only client verifies the chain");
        assert!(accepted.is_ok());
        assert_eq!(sent, 2, "the server sends the leaf and its intermediate");
    }
}
