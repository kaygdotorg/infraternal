//! A client reaches only the node its permission names, and both ends derive the
//! same value to prove the client key against (contracts/node-service.md §3).
use super::*;
use crate::{node_fixtures, remote_tls};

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
