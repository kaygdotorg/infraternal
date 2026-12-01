//! Sends one authenticated HTTP request to a reviewed HTTPS endpoint.
//!
//! Upstream headers and bodies remain on the proxy. Until the reply contract
//! is approved, callers receive only a locally generated success or failure.

use super::{
    proxy_policy::Destination,
    proxy_vault::{Injection, StoredKey},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{Empty, Full};
use hyper::{Request, Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use std::{pin::Pin, time::Duration};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use url::{Position, Url};
use zeroize::Zeroizing;

/// Bound DNS, connect, TLS and delivery together so a service cannot keep a request open.
const OUTBOUND_TIMEOUT: Duration = Duration::from_secs(15);

/// One path and method from the proxy operator's reviewed list.
pub struct ReviewedEndpoint {
    /// Canonical rule that must also appear in the app grant and the vault entry.
    pub(crate) destination: Destination,
    /// Parsed canonical URL. The caller never controls connection settings.
    url: Url,
}

impl ReviewedEndpoint {
    /// Accept an exact HTTPS URL and method, with no query, user info or fragment.
    #[must_use]
    pub fn new(destination: Destination) -> Option<Self> {
        let url = destination.reviewed_url()?;
        Some(Self { destination, url })
    }

    /// The host name from reviewed configuration, suitable for audit records.
    pub(crate) fn host(&self) -> &str {
        &self.url[Position::BeforeHost..Position::AfterHost]
    }
}

/// Small, non-secret result of the HTTPS request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The upstream acknowledged the request.
    Acknowledged,
    /// The request failed, timed out, or returned a redirect or error.
    UpstreamFailure,
}

impl Outcome {
    /// Consume an upstream reply without forwarding any header, body or status text.
    fn from_upstream<B>(response: Response<B>) -> Self {
        let delivered = response.status().is_success();
        drop(response);
        if delivered {
            Self::Acknowledged
        } else {
            Self::UpstreamFailure
        }
    }

    /// The caller receives a fresh response that contains no service data.
    #[must_use]
    pub fn response(self) -> Response<Empty<Bytes>> {
        let mut response = Response::new(Empty::new());
        *response.status_mut() = match self {
            Self::Acknowledged => StatusCode::NO_CONTENT,
            Self::UpstreamFailure => StatusCode::BAD_GATEWAY,
        };
        response
    }
}

/// HTTPS client using the same protected operating system root store as release downloads.
pub(crate) struct Client(
    /// TLS policy shared for requests to reviewed public HTTPS endpoints.
    pub(crate) SslConnector,
);

impl Client {
    /// Load public trust roots once per proxy process.
    pub(crate) fn new() -> Result<Self, Outcome> {
        let mut tls =
            SslConnector::builder(SslMethod::tls_client()).map_err(|_| Outcome::UpstreamFailure)?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(|_| Outcome::UpstreamFailure)?;
        tls.set_verify(SslVerifyMode::PEER);
        tls.set_cert_store(
            infraternal_plugin_api::tls_roots::public_root_store()
                .map_err(|_| Outcome::UpstreamFailure)?,
        );
        Ok(Self(tls.build()))
    }

    /// Open one verified connection and send one request. A redirect ends this operation.
    pub(crate) async fn send(
        &self,
        endpoint: &ReviewedEndpoint,
        key: StoredKey,
        body: Bytes,
    ) -> Outcome {
        tokio::time::timeout(OUTBOUND_TIMEOUT, self.exchange(endpoint, key, body))
            .await
            .ok()
            .flatten()
            .unwrap_or(Outcome::UpstreamFailure)
    }

    /// The request credential reaches the wire only after TLS has verified the reviewed host.
    async fn exchange(
        &self,
        endpoint: &ReviewedEndpoint,
        key: StoredKey,
        body: Bytes,
    ) -> Option<Outcome> {
        let host = endpoint.host();
        let port = endpoint.url.port_or_known_default()?;
        let connector = self.0.configure().ok()?.into_ssl(host).ok()?;
        let socket = TcpStream::connect((host, port)).await.ok()?;
        let mut stream = SslStream::new(connector, socket).ok()?;
        Pin::new(&mut stream).connect().await.ok()?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .ok()?;
        let _connection = AbortConnection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let request = request(&endpoint.url, &endpoint.destination.method, &key, body)?;
        drop(key);
        let response = sender.send_request(request).await.ok()?;
        Some(Outcome::from_upstream(response))
    }
}

/// Dropping delivery on revocation or timeout also closes its socket driver.
struct AbortConnection(tokio::task::JoinHandle<()>);

impl Drop for AbortConnection {
    /// Stop the one request's HTTP connection.
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Use the reviewed origin and path instead of copying any inbound header or URI.
fn request(url: &Url, method: &str, key: &StoredKey, body: Bytes) -> Option<Request<Full<Bytes>>> {
    let (name, value) = authorization_header(key)?;
    Request::builder()
        .method(method)
        .uri(url.path())
        .header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        )
        .header(name, value)
        .body(Full::new(body))
        .ok()
}

/// Build the one sensitive header from the vault, independent of the caller's HTTP headers.
fn authorization_header(key: &StoredKey) -> Option<(header::HeaderName, header::HeaderValue)> {
    if !key.injection.valid() {
        return None;
    }
    let mut text = Zeroizing::new(String::new());
    let name = match &key.injection {
        Injection::Header { name } => {
            text.push_str(&key.value);
            header::HeaderName::from_bytes(name.as_bytes()).ok()?
        }
        Injection::Bearer => {
            text.push_str("Bearer ");
            text.push_str(&key.value);
            header::AUTHORIZATION
        }
        Injection::Basic { username } => {
            let mut cleartext = Zeroizing::new(String::from(username));
            cleartext.push(':');
            cleartext.push_str(&key.value);
            text.push_str("Basic ");
            STANDARD.encode_string(cleartext.as_bytes(), &mut text);
            header::AUTHORIZATION
        }
    };
    let mut value = header::HeaderValue::from_bytes(text.as_bytes()).ok()?;
    value.set_sensitive(true);
    Some((name, value))
}

#[cfg(test)]
#[path = "proxy_http_tests.rs"]
mod tests;
