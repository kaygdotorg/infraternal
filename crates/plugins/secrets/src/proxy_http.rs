//! Sends one authenticated HTTP request to a host authorized by its vault key.
//!
//! The response goes through the key's trusted-host policy before any upstream
//! bytes reach the caller.

use super::{
    proxy_policy::{Destination, PrivateOrigin, REQUEST_METHODS},
    proxy_reply::Reply,
    proxy_vault::{Injection, StoredKey},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Request, Uri, header, http::uri::Authority};
use hyper_util::rt::TokioIo;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, DnsName, ServerName},
};
use std::{
    io::{self, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs as _},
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
use zeroize::{Zeroize, Zeroizing};

/// Bound DNS, connect, TLS and delivery together so a service cannot keep a request open.
const OUTBOUND_TIMEOUT: Duration = Duration::from_secs(15);

/// Checked HTTPS target. Its path and Host header share one wiping allocation.
pub struct HttpsEndpoint {
    /// Parsed authority for the audit, vault policy, DNS and TLS.
    authority: Authority,
    /// The request line uses this slice at the TLS writer.
    path: Bytes,
    /// Wire authority omits the default port, even when the caller wrote it.
    host_header: Bytes,
    /// Port used for both authorization and connection.
    port: u16,
    /// A known static method, copied from the allowlist.
    method: Method,
}

impl HttpsEndpoint {
    /// Accept a canonical HTTPS URL with an explicit path and no query,
    /// fragment or user info. Validate bytes while their wiping owner is live.
    #[must_use]
    pub fn new(destination: &Destination<'_>) -> Option<Self> {
        const SCHEME: &str = "https://";
        if destination.url.len() > 2048 {
            return None;
        }
        let method = REQUEST_METHODS
            .iter()
            .find(|method| method.as_str() == destination.method.as_ref())?
            .clone();
        let bytes = Bytes::from_owner(TargetBytes(destination.url.as_bytes().to_vec()));
        let authority = Uri::from_maybe_shared(bytes.clone())
            .ok()?
            .into_parts()
            .authority?;
        let host = authority.host();
        let path_start = SCHEME.len() + authority.as_str().len();
        if !bytes.starts_with(SCHEME.as_bytes()) || !canonical_host(host) {
            return None;
        }
        let path = bytes.get(path_start..)?;
        if !canonical_path(path) {
            return None;
        }
        let port = match authority.as_str().strip_prefix(host)? {
            "" => 443,
            suffix => {
                let digits = suffix.strip_prefix(':')?;
                if !matches!(digits.as_bytes(), [b'1'..=b'9', ..])
                    || !digits.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return None;
                }
                digits.parse::<u16>().ok()?
            }
        };
        let host_end = if port == 443 {
            SCHEME.len() + host.len()
        } else {
            path_start
        };
        Some(Self {
            authority,
            path: bytes.slice(path_start..),
            host_header: bytes.slice(SCHEME.len()..host_end),
            port,
            method,
        })
    }

    /// The audit and vault use only the host and effective port, without the path.
    pub(crate) fn origin(&self) -> PrivateOrigin {
        PrivateOrigin::https(self.authority.host(), self.port)
    }

    /// DNS and TLS use the checked hostname without IPv6 brackets.
    fn host(&self) -> &str {
        self.authority.host().trim_matches(['[', ']'])
    }
}

/// Receive-target slices erase their backing bytes after the last one drops.
struct TargetBytes(Vec<u8>);

impl AsRef<[u8]> for TargetBytes {
    /// Expose the initialized target bytes to shared slices.
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for TargetBytes {
    /// Inspect in-place erasure in tests before releasing the allocation.
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
        #[cfg(test)]
        TARGET_ERASED.with(|probe| {
            if probe.get().is_some() {
                probe.set(Some(self.0.iter().all(|&byte| byte == 0)));
            }
        });
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only observation of target storage while it is still owned.
    static TARGET_ERASED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Accept the canonical spelling of IP literals and lowercase DNS names.
/// A numeric final label must parse as IPv4, since URL parsers treat it as IP.
fn canonical_host(host: &str) -> bool {
    if host.len() > 253 || host.contains('@') {
        return false;
    }
    if let Some(ip) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        let Ok(ip) = ip.parse::<Ipv6Addr>() else {
            return false;
        };
        let mut scratch = Zeroizing::new([0_u8; 41]);
        let mut remaining = scratch.as_mut_slice();
        // Host's formatter supplies the canonical URL spelling, including brackets.
        return write!(remaining, "{}", url::Host::<&str>::Ipv6(ip)).is_ok()
            && host.len() == 41 - remaining.len()
            && host.as_bytes() == &scratch[..host.len()];
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let last = host
        .trim_end_matches('.')
        .rsplit('.')
        .next()
        .unwrap_or_default();
    DnsName::try_from(host).is_ok()
        && !host.bytes().any(|byte| byte.is_ascii_uppercase())
        && !last.bytes().all(|byte| byte.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Reject path spellings that an HTTPS URL parser would normalize.
fn canonical_path(path: &[u8]) -> bool {
    path.starts_with(b"/")
        && path.iter().all(|&byte| {
            matches!(byte, b'!'..=b'~')
                && !matches!(
                    byte,
                    b'"' | b'#' | b'<' | b'>' | b'?' | b'\\' | b'`' | b'{' | b'}'
                )
        })
        && !path.split(|&byte| byte == b'/').any(|segment| {
            [b".".as_slice(), b"..", b"%2e", b".%2e", b"%2e.", b"%2e%2e"]
                .iter()
                .any(|dot| segment.eq_ignore_ascii_case(dot))
        })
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
        match self.prepare(endpoint, revocation).await {
            Some(connection) => connection.send(endpoint, key, body).await,
            None => Reply::fixed(Outcome::UpstreamFailure),
        }
    }

    /// Resolve, dial, and authenticate the reviewed host with no HTTP request to send.
    pub(crate) async fn prepare(
        &self,
        endpoint: &HttpsEndpoint,
        revocation: watch::Receiver<bool>,
    ) -> Option<PreparedConnection> {
        let deadline = tokio::time::Instant::now() + OUTBOUND_TIMEOUT;
        let stream = tokio::time::timeout_at(deadline, self.connect(endpoint, revocation))
            .await
            .ok()??;
        Some(PreparedConnection { stream, deadline })
    }

    /// Authenticate TLS and bind transport writes to the grant's live revocation flag.
    async fn connect(
        &self,
        endpoint: &HttpsEndpoint,
        revocation: watch::Receiver<bool>,
    ) -> Option<UpstreamTls> {
        let port = endpoint.port;
        // Move a sharing authority into the blocking resolver. Tokio's &str
        // lookup adapter would duplicate the hostname into an ordinary String.
        let authority = endpoint.authority.clone();
        let addresses = tokio::task::spawn_blocking(move || {
            (authority.host().trim_matches(['[', ']']), port).to_socket_addrs()
        })
        .await
        .ok()?
        .ok()?;
        let mut checked = Vec::new();
        for address in addresses {
            if !unicast_endpoint(address.ip()) || checked.len() == 32 {
                return None;
            }
            checked.push(address);
        }
        let socket = TcpStream::connect(checked.as_slice()).await.ok()?;
        let name = ServerName::try_from(endpoint.host()).ok()?.to_owned();
        self.tls
            .connect_with(name, UpstreamSocket { socket, revocation }, |connection| {
                connection.enable_receive_buffer_wiping();
            })
            .await
            .ok()
    }
}

/// A verified TLS stream whose writes remain bound to the active grant.
type UpstreamTls = tokio_rustls::client::TlsStream<UpstreamSocket<TcpStream>>;

/// A TLS connection ready to receive an admitted request. It owns no HTTP bytes or key.
pub(crate) struct PreparedConnection {
    /// Keep the authenticated peer and revocation guard from preparation.
    stream: UpstreamTls,
    /// Keep one time budget across connection setup and application delivery.
    deadline: tokio::time::Instant,
}

impl PreparedConnection {
    /// Send exactly one authorized HTTP request on the prepared transport.
    pub(crate) async fn send(self, endpoint: &HttpsEndpoint, key: StoredKey, body: Bytes) -> Reply {
        tokio::time::timeout_at(
            self.deadline,
            Self::exchange(self.stream, endpoint, key, body),
        )
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| Reply::fixed(Outcome::UpstreamFailure))
    }

    /// Inject the credential at the TLS writer once the caller supplies its admitted key.
    async fn exchange(
        stream: UpstreamTls,
        endpoint: &HttpsEndpoint,
        key: StoredKey,
        body: Bytes,
    ) -> Option<Reply> {
        let hybrid = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .is_some_and(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
        let header = authorization_header(&key)?;
        let transport = SensitiveHeaderIo::new(stream, header).with_target(endpoint);
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .writev(true)
            .wipe_read_buffers(true)
            .handshake(TokioIo::new(transport))
            .await
            .ok()?;
        let request = request(endpoint, body)?;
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

/// Insert the checked credential and optional path at the TLS writer.
/// The wiping head owns them outside Hyper's regular write buffer.
///
/// Use this with Hyper's HTTP/1 client and `writev(true)`. The client queues
/// its complete HTTP head ahead of the body buffers. A split head fails closed.
pub struct SensitiveHeaderIo<S> {
    /// Only an already authenticated connection should carry this writer.
    socket: S,
    /// Moved out exactly once when the complete request head arrives.
    header: Option<(header::HeaderName, header::HeaderValue)>,
    /// Keep the received path and host away from Hyper's ordinary write buffer.
    target: Option<(Bytes, Bytes)>,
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
            target: None,
            pending: None,
            written: 0,
        }
    }

    /// Send the validated path and host at the same wiping boundary as the key.
    fn with_target(mut self, endpoint: &HttpsEndpoint) -> Self {
        self.target = Some((endpoint.path.clone(), endpoint.host_header.clone()));
        self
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
            let start = if self.target.is_some() {
                Some(
                    memchr::memchr(b' ', &buf[..end])
                        .map(|space| space + 1)
                        .filter(|start| buf[*start..end].starts_with(b"/ HTTP/1.1\r\n"))
                        .ok_or(io::ErrorKind::InvalidData)?,
                )
            } else {
                None
            };
            let (name, value) = self.header.take().ok_or(io::ErrorKind::InvalidData)?;
            let target = self.target.take();
            let mut head = Zeroizing::new(Vec::with_capacity(
                end + name.as_str().len()
                    + value.len()
                    + 6
                    + target
                        .as_ref()
                        .map_or(0, |(path, host)| path.len() + host.len() + 8),
            ));
            if let (Some(start), Some((path, host))) = (start, target) {
                head.extend_from_slice(&buf[..start]);
                head.extend_from_slice(&path);
                head.extend_from_slice(&buf[start + 1..end]);
                head.extend_from_slice(b"host: ");
                head.extend_from_slice(&host);
                head.extend_from_slice(b"\r\n");
            } else {
                head.extend_from_slice(&buf[..end]);
            }
            head.extend_from_slice(name.as_str().as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(value.as_bytes());
            head.extend_from_slice(b"\r\n\r\n");
            self.pending = Some(head);
            return Poll::Ready(Ok(end + 2));
        }
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    /// Replace the leading HTTP head and pass all body slices through without copying.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_head(cx))?;
        if self.header.is_some() {
            let head = buffers.iter().find(|buffer| !buffer.is_empty());
            return self.poll_write(cx, head.map_or(&[], |head| &head[..]));
        }
        Pin::new(&mut self.socket).poll_write_vectored(cx, buffers)
    }

    /// Let Hyper queue the head and body as separate buffers.
    fn is_write_vectored(&self) -> bool {
        true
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

/// Give Hyper a static path. The wiping TLS writer inserts the validated path.
fn request(endpoint: &HttpsEndpoint, body: Bytes) -> Option<Request<Full<Bytes>>> {
    Request::builder()
        .method(endpoint.method.clone())
        .uri("/")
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
