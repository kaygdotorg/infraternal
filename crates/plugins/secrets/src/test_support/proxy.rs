//! Run the node and upstream HTTP adapters with a disposable loopback origin.

use crate::{
    proxy_http::{Client, HttpsEndpoint},
    proxy_node::serve_http,
    proxy_policy::Destination,
    proxy_reply::read_received_body,
    proxy_tls,
    proxy_vault::{Injection, StoredKey},
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode, service::service_fn};
use rustls::{RootCertStore, pki_types::CertificateDer};
use std::{convert::Infallible, io, net::SocketAddr};
use tokio::{net::TcpStream, sync::watch};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

/// Issue a TLS identity valid only for this fixture's localhost connection.
///
/// # Errors
/// Returns a TLS or key setup error.
pub fn identity() -> io::Result<(TlsAcceptor, CertificateDer<'static>, [u8; 32])> {
    let key = proxy_tls::new_key().map_err(io::Error::other)?;
    let cert = proxy_tls::certificate(&key, "localhost").map_err(io::Error::other)?;
    let pin = openssl::sha::sha256(&key.public_key_to_der().map_err(io::Error::other)?);
    let der = cert.to_der().map_err(io::Error::other)?.into();
    Ok((proxy_tls::server(&key, &cert)?, der, pin))
}

/// Forward one synthetic HTTPS request using the production HTTP and TLS adapters.
///
/// Only an IPv4 loopback origin is accepted. This fixture needs no grant,
/// key store or credential from the operator.
///
/// # Errors
/// Returns an error when the fixture cannot build its isolated trust configuration.
pub async fn forward(
    tls: &TlsAcceptor,
    incoming: TcpStream,
    origin: SocketAddr,
    certificate: CertificateDer<'static>,
) -> io::Result<()> {
    if !origin.ip().is_loopback() || !origin.is_ipv4() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut roots = RootCertStore::empty();
    roots.add(certificate).map_err(io::Error::other)?;
    let client = Client {
        tls: proxy_tls::upstream(roots).map_err(io::Error::other)?,
    };
    let target = format!("https://localhost:{}/request", origin.port());
    let endpoint = HttpsEndpoint::new(&Destination {
        method: "POST".into(),
        url: target.as_str().into(),
    })
    .ok_or(io::ErrorKind::InvalidInput)?;
    let handler = service_fn(|request: hyper::Request<hyper::body::Incoming>| async {
        let response =
            if let Some((body, _)) = read_received_body(request.into_body(), 1024 * 1024).await {
                let key = StoredKey {
                    value: Zeroizing::new("fixture-only-origin-credential".to_owned()),
                    injection: Injection::Bearer,
                    pass_response: true,
                    applied: None,
                };
                let (_active, revocation) = watch::channel(false);
                client
                    .send(&endpoint, key, Bytes::from_owner(body), revocation)
                    .await
                    .into_response()
            } else {
                let mut reply = Response::new(Full::new(Bytes::new()));
                *reply.status_mut() = StatusCode::BAD_REQUEST;
                reply
            };
        Ok::<_, Infallible>(response)
    });
    serve_http(tls, incoming, handler).await;
    Ok(())
}
