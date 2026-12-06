//! A client reaches only the node its permission names, and both ends derive the
//! same value to prove the client key against (contracts/node-service.md §3).
use super::*;
use crate::{node_fixtures, remote_tls};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use std::pin::Pin;

/// The wire-format form used by the OpenSSL test client.
const ALPN: &[u8] = b"\x12infraternal/node/1";

/// Serve one handshake with `identity` and dial it as the node `expected`.
async fn handshake(
    identity: &Identity,
    roots: &[X509],
    expected: Uuid,
) -> (io::Result<[u8; 32]>, io::Result<[u8; 32]>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = acceptor(identity).unwrap();
    let node = async {
        let (socket, _) = listener.accept().await?;
        accept(socket, &config).await
    };
    let client = connect(address, expected, roots);
    let (node, client) = tokio::join!(node, client);
    (
        node.map(|(_, material)| material),
        client.map(|(_, material)| material),
    )
}

/// The named node is reached and both ends share the proof value.
#[tokio::test]
async fn the_named_node_is_reached_and_both_ends_share_the_proof_value() {
    let ca = node_fixtures::root();
    let host = Uuid::new_v4();
    let identity = node_fixtures::host(&ca, host);
    let (node, client) = handshake(&identity, std::slice::from_ref(&ca.certificate), host).await;
    let (node, client) = (node.unwrap(), client.unwrap());
    assert_eq!(node, client);
    let (again, _) = handshake(&identity, std::slice::from_ref(&ca.certificate), host).await;
    assert_ne!(again.unwrap(), node, "each connection has its own value");
}

/// Another node, another CA or another kind of certificate is refused.
#[tokio::test]
async fn another_node_another_ca_or_another_kind_of_certificate_is_refused() {
    let ca = node_fixtures::root();
    let host = Uuid::new_v4();
    let roots = std::slice::from_ref(&ca.certificate);
    for impostor in [
        node_fixtures::host(&ca, Uuid::new_v4()),
        node_fixtures::host(&node_fixtures::root(), host),
        node_fixtures::grant_key(&ca),
        remote_tls::tests::leaf(&ca, true),
    ] {
        let (_, client) = handshake(&impostor, roots, host).await;
        assert!(client.is_err());
    }
    // No trusted root at all is a refusal, not a fallback to the system's.
    let identity = node_fixtures::host(&ca, host);
    let (_, client) = handshake(&identity, &[], host).await;
    assert!(client.is_err());
}

/// Dial with one TLS 1.3 key exchange group and the chosen ALPN, if any.
async fn dial_with(address: SocketAddr, alpn: Option<&[u8]>, group: &str) {
    let mut config = SslConnector::builder(SslMethod::tls_client()).unwrap();
    config.set_verify(SslVerifyMode::NONE);
    config
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    config.set_groups_list(group).unwrap();
    if let Some(alpn) = alpn {
        config.set_alpn_protos(alpn).unwrap();
    }
    let ssl = config
        .build()
        .configure()
        .unwrap()
        .verify_hostname(false)
        .use_server_name_indication(false)
        .into_ssl("")
        .unwrap();
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut stream = tokio_openssl::SslStream::new(ssl, Carrier::Tcp(socket)).unwrap();
    // The client may or may not finish its own handshake; only the node's verdict counts.
    let _ = Pin::new(&mut stream).connect().await;
}

/// A peer that offers no protocol, or another one, is refused by the node, so
/// nothing but this contract's framing is ever spoken on the listener.
#[tokio::test]
async fn a_peer_that_does_not_select_the_node_protocol_is_refused() {
    let ca = node_fixtures::root();
    let identity = node_fixtures::host(&ca, Uuid::new_v4());
    let config = acceptor(&identity).unwrap();
    for offered in [
        None,
        Some(&b"\x08http/1.1"[..]),
        Some(&b"\x12infraternal/node/2"[..]),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let node = async {
            let (socket, _) = listener.accept().await?;
            accept(socket, &config).await
        };
        let (node, ()) = tokio::join!(node, dial_with(address, offered, "X25519MLKEM768"));
        assert!(node.is_err(), "{offered:?}");
    }
    // The right protocol, on the same dial, is accepted.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node = async {
        let (socket, _) = listener.accept().await?;
        accept(socket, &config).await
    };
    let (node, ()) = tokio::join!(node, dial_with(address, Some(ALPN), "X25519MLKEM768"));
    assert!(node.is_ok());
}

/// The right ALPN alone cannot admit a client that only offers classical exchange.
#[tokio::test]
async fn a_classical_only_client_is_refused_before_admission() {
    let ca = node_fixtures::root();
    let identity = node_fixtures::host(&ca, Uuid::new_v4());
    let config = acceptor(&identity).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node = async {
        let (socket, _) = listener.accept().await?;
        accept(socket, &config).await
    };
    let (node, ()) = tokio::join!(node, dial_with(address, Some(ALPN), "X25519"));
    assert_eq!(
        node.err().expect("classical TLS was accepted").to_string(),
        tls_hybrid::required().to_string()
    );
}
