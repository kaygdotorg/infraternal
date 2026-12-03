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
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use std::{net::IpAddr, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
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
        self.url
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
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
    pub(crate) tls: TlsConnector,
}

impl Client {
    /// Load public trust roots once per proxy process.
    pub(crate) fn new() -> Result<Self, Outcome> {
        let mut roots = RootCertStore::empty();
        if let Some(path) = infraternal_plugin_api::tls_roots::first_present() {
            let bundle = std::fs::read(path).map_err(|_| Outcome::UpstreamFailure)?;
            let certificates = openssl::x509::X509::stack_from_pem(&bundle)
                .map_err(|_| Outcome::UpstreamFailure)?
                .iter()
                .map(|cert| cert.to_der().map(CertificateDer::from))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Outcome::UpstreamFailure)?;
            if roots.add_parsable_certificates(certificates).0 == 0 {
                return Err(Outcome::UpstreamFailure);
            }
        }
        let tls = crate::proxy_tls::upstream(roots).map_err(|_| Outcome::UpstreamFailure)?;
        Ok(Self { tls })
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
        let name = ServerName::try_from(host.to_owned()).ok()?;
        let addresses = tokio::net::lookup_host((host, port)).await.ok()?;
        let mut checked = Vec::new();
        for address in addresses {
            if !unicast_endpoint(address.ip()) || checked.len() == 32 {
                return None;
            }
            checked.push(address);
        }
        let socket = TcpStream::connect(checked.as_slice()).await.ok()?;
        let stream = self.tls.connect(name, socket).await.ok()?;
        let hybrid = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .is_some_and(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .ok()?;
        let request = request(&endpoint.url, &endpoint.destination.method, &key, body)?;
        let receive = async {
            let response = sender.send_request(request).await.ok()?;
            let mut reply = Reply::from_upstream(response, &key).await;
            if !hybrid {
                reply.mark_classical_tls();
            }
            Some(reply)
        };
        // Both futures own the socket within this call. A revoke or timeout
        // drops the driver in place, without waiting for a spawned task to stop.
        tokio::pin!(receive);
        tokio::select! {
            biased;
            reply = &mut receive => reply,
            _ = connection => receive.await,
        }
    }
}

/// Community accepts public and private unicast targets. Never dial an unspecified or group address.
fn unicast_endpoint(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or_else(
            || !ip.is_unspecified() && !ip.is_multicast(),
            |v4| unicast_endpoint(v4.into()),
        ),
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
