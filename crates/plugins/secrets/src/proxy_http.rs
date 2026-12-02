//! Sends one authenticated HTTP request to a host authorized by its vault key.
//!
//! The response goes through the key's trusted-host policy before any upstream
//! bytes reach the caller.

use super::{
    proxy_policy::Destination,
    proxy_reply::Reply,
    proxy_vault::{Injection, StoredKey},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, header};
use hyper_util::rt::TokioIo;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use std::{net::IpAddr, pin::Pin, time::Duration};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use url::{Position, Url};
use zeroize::Zeroizing;

/// Bound DNS, connect, TLS and delivery together so a service cannot keep a request open.
const OUTBOUND_TIMEOUT: Duration = Duration::from_secs(15);

/// Parsed HTTPS request that still needs authorization from the key policy.
pub struct HttpsEndpoint {
    /// Requested method and URL, checked before any key is opened.
    pub(crate) destination: Destination,
    /// Parsed canonical URL. The caller never controls connection settings.
    url: Url,
}

impl HttpsEndpoint {
    /// Accept an exact HTTPS URL and method, with no query, user info or fragment.
    #[must_use]
    pub fn new(destination: Destination) -> Option<Self> {
        let url = destination.https_url()?;
        Some(Self { destination, url })
    }

    /// The approved origin includes the port even when the URL omits it.
    pub(crate) fn origin(&self) -> Option<String> {
        super::proxy_policy::https_origin(&self.url)
    }

    /// The parsed hostname compared with the vault's policy.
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

/// HTTPS client using the same protected operating system root store as release downloads.
pub(crate) struct Client {
    /// TLS policy shared for requests to approved HTTPS hosts.
    pub(crate) tls: SslConnector,
    /// The in-process TLS fixture needs an isolated loopback listener.
    #[cfg(test)]
    pub(crate) fixture_loopback: bool,
}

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
        Ok(Self {
            tls: tls.build(),
            #[cfg(test)]
            fixture_loopback: false,
        })
    }

    /// Open one verified connection and send one request. A redirect ends this operation.
    pub(crate) async fn send(
        &self,
        endpoint: &HttpsEndpoint,
        key: StoredKey,
        body: Bytes,
    ) -> Reply {
        tokio::time::timeout(OUTBOUND_TIMEOUT, self.exchange(endpoint, key, body))
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| Reply::fixed(Outcome::UpstreamFailure))
    }

    /// The request credential reaches the wire only after TLS has verified the authorized host.
    async fn exchange(
        &self,
        endpoint: &HttpsEndpoint,
        key: StoredKey,
        body: Bytes,
    ) -> Option<Reply> {
        let host = endpoint.host();
        let port = endpoint.url.port_or_known_default()?;
        let connector = self.tls.configure().ok()?.into_ssl(host).ok()?;
        let addresses = tokio::net::lookup_host((host, port)).await.ok()?;
        let mut checked = Vec::new();
        for address in addresses {
            #[cfg(test)]
            let fixture = self.fixture_loopback && address.ip().is_loopback();
            #[cfg(not(test))]
            let fixture = false;
            if !(fixture || public_endpoint(address.ip())) || checked.len() == 32 {
                return None;
            }
            checked.push(address);
        }
        let socket = TcpStream::connect(checked.as_slice()).await.ok()?;
        let mut stream = SslStream::new(connector, socket).ok()?;
        Pin::new(&mut stream).connect().await.ok()?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .ok()?;
        let _connection = AbortConnection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let request = request(&endpoint.url, &endpoint.destination.method, &key, body)?;
        let response = sender.send_request(request).await.ok()?;
        Some(Reply::from_upstream(response, &key).await)
    }
}

/// Refuse private, special-use and translated destinations before opening a socket.
fn public_endpoint(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return public_endpoint(mapped.into());
            }
            let [a, b, ..] = ip.segments();
            matches!(a, 0x2000..=0x3fff)
                && !matches!((a, b), (0x2001, 0..=0x1ff | 0xdb8) | (0x2002 | 0x3fff, _))
        }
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

/// Use the parsed HTTPS origin and path instead of copying any inbound header or URI.
fn request(url: &Url, method: &str, key: &StoredKey, body: Bytes) -> Option<Request<Full<Bytes>>> {
    let (name, value) = authorization_header(key)?;
    Request::builder()
        .method(method)
        .uri(url.path())
        .header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        )
        .header(header::ACCEPT_ENCODING, "identity")
        .header(name, value)
        .body(Full::new(body))
        .ok()
}

/// Build the one sensitive header from the vault, independent of the caller's HTTP headers.
pub(crate) fn authorization_header(
    key: &StoredKey,
) -> Option<(header::HeaderName, header::HeaderValue)> {
    if !key.injection.valid() {
        return None;
    }
    let (name, text) = match &key.injection {
        Injection::Header { name } => (
            header::HeaderName::from_bytes(name.as_bytes()).ok()?,
            Zeroizing::new(key.value.as_bytes().to_vec()),
        ),
        Injection::Bearer => (
            header::AUTHORIZATION,
            header_bytes(b"Bearer ", key.value.as_bytes()),
        ),
        Injection::Basic { username } => {
            let mut cleartext =
                Zeroizing::new(Vec::with_capacity(username.len() + 1 + key.value.len()));
            cleartext.extend_from_slice(username.as_bytes());
            cleartext.push(b':');
            cleartext.extend_from_slice(key.value.as_bytes());
            let encoded_len = base64::encoded_len(cleartext.len(), true)?;
            let mut text = Zeroizing::new(vec![0; 6 + encoded_len]);
            text[..6].copy_from_slice(b"Basic ");
            STANDARD.encode_slice(&*cleartext, &mut text[6..]).ok()?;
            (header::AUTHORIZATION, text)
        }
    };
    let value = wiping_header(text).ok()?;
    Some((name, value))
}

/// Assemble a credential header without growing an allocation holding secret bytes.
fn header_bytes(prefix: &[u8], value: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut text = Zeroizing::new(Vec::with_capacity(prefix.len() + value.len()));
    text.extend_from_slice(prefix);
    text.extend_from_slice(value);
    text
}

/// Give the HTTP header a wiping owner and hide it from debug output.
///
/// # Errors
/// Refuses bytes that the HTTP header format cannot carry.
pub fn wiping_header(
    text: Zeroizing<Vec<u8>>,
) -> Result<header::HeaderValue, header::InvalidHeaderValue> {
    let mut value = header::HeaderValue::from_maybe_shared(Bytes::from_owner(text))?;
    value.set_sensitive(true);
    Ok(value)
}

/// Checks request header assembly and credential echo filtering.
#[cfg(test)]
#[path = "proxy_http_tests.rs"]
mod tests;
