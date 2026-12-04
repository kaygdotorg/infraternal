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
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::watch,
};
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
        revocation: watch::Receiver<bool>,
    ) -> Reply {
        tokio::time::timeout(
            OUTBOUND_TIMEOUT,
            self.exchange(endpoint, key, body, revocation),
        )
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
        revocation: watch::Receiver<bool>,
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
        let stream = self
            .tls
            .connect_with(name, UpstreamSocket { socket, revocation }, |connection| {
                connection.enable_receive_buffer_wiping();
            })
            .await
            .ok()?;
        let hybrid = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .is_some_and(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
        let header = authorization_header(&key)?;
        let transport = SensitiveHeaderIo::new(stream, header);
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .writev(false)
            .wipe_read_buffers(true)
            .handshake(TokioIo::new(transport))
            .await
            .ok()?;
        let request = request(&endpoint.url, &endpoint.destination.method, body)?;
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

/// Gate socket writes below TLS so a revoked grant cannot flush buffered records.
struct UpstreamSocket<S> {
    /// The one request's socket is owned by its cancellable exchange.
    socket: S,
    /// Its read guard and the revoker's write guard serialize socket writes.
    revocation: watch::Receiver<bool>,
}

impl<S: AsyncWrite + Unpin> UpstreamSocket<S> {
    /// Hold the grant open through the actual nonblocking socket poll.
    fn poll_open<T>(
        &mut self,
        poll: impl FnOnce(Pin<&mut S>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let revoked = self.revocation.borrow();
        if *revoked {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        let result = poll(Pin::new(&mut self.socket));
        drop(revoked);
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UpstreamSocket<S> {
    /// Reject all new TLS records after revocation.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_open(|socket| socket.poll_write(cx, buf))
    }

    /// Hold the revocation guard over an entire vectored TLS write.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_open(|socket| socket.poll_write_vectored(cx, buffers))
    }

    /// Preserve the underlying socket's ability to combine adjacent TLS records.
    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    /// Reject pending record flushes after revocation.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_open(|socket| socket.poll_flush(cx))
    }

    /// Drop the revoked transport without sending more protocol bytes.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_open(|socket| socket.poll_shutdown(cx))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UpstreamSocket<S> {
    /// The owning exchange is cancelled on revocation even when no read is ready.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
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

/// Inject one checked header at the TLS writer, outside Hyper's request buffer.
///
/// Use this with Hyper's HTTP/1 client and `writev(false)`. The client presents
/// the complete HTTP head before its body. A different framing fails closed.
pub struct SensitiveHeaderIo<S> {
    /// Only an already authenticated connection should carry this writer.
    socket: S,
    /// Moved out exactly once when the complete request head arrives.
    header: Option<(header::HeaderName, header::HeaderValue)>,
    /// The serialized head is wiped on completion, error or cancellation.
    pending: Option<Zeroizing<Vec<u8>>>,
    /// Bytes already accepted by the TLS writer.
    written: usize,
}

impl<S: Unpin> SensitiveHeaderIo<S> {
    /// Wrap a TLS stream immediately before the HTTP/1 handshake.
    #[must_use]
    pub fn new(socket: S, header: (header::HeaderName, header::HeaderValue)) -> Self {
        Self {
            socket,
            header: Some(header),
            pending: None,
            written: 0,
        }
    }
}

impl<S: AsyncWrite + Unpin> SensitiveHeaderIo<S> {
    /// Advance the serialized head before writing any body bytes.
    fn poll_head(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(head) = &self.pending {
            while self.written < head.len() {
                let count =
                    ready!(Pin::new(&mut self.socket).poll_write(cx, &head[self.written..]))?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.written += count;
            }
        }
        self.pending = None;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SensitiveHeaderIo<S> {
    /// Build the head once. Hyper retains only the ordinary request headers.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_head(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.header.is_some() {
            let end = memchr::memmem::find(buf, b"\r\n\r\n")
                .filter(|end| *end < 8192)
                .ok_or(io::ErrorKind::InvalidData)?
                + 2;
            let (name, value) = self.header.take().ok_or(io::ErrorKind::InvalidData)?;
            let mut head = Zeroizing::new(Vec::with_capacity(
                end + name.as_str().len() + value.len() + 6,
            ));
            head.extend_from_slice(&buf[..end]);
            head.extend_from_slice(name.as_str().as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(value.as_bytes());
            head.extend_from_slice(b"\r\n\r\n");
            self.pending = Some(head);
            return Poll::Ready(Ok(end + 2));
        }
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    /// Flush a completed Hyper head even when there is no request body.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_head(cx))?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    /// Complete an ordinary close. Cancellation drops the stream and wipes its head.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_head(cx))?;
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SensitiveHeaderIo<S> {
    /// The standard Hyper parser still processes the complete upstream response.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

/// Use the parsed HTTPS origin and path instead of copying any inbound header or URI.
fn request(url: &Url, method: &str, body: Bytes) -> Option<Request<Full<Bytes>>> {
    Request::builder()
        .method(method)
        .uri(url.path())
        .header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        )
        .header(header::ACCEPT_ENCODING, "identity")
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
