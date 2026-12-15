//! Carries the leg-B mutual TLS link through the public HTTPS listener [168,196], #291, #559.
//!
//! When QUIC and TCP/TLS to the server's own port are blocked, the
//! infraternal agent opens `wss://<public origin>/remote/agent` and runs the
//! very same leg-B TLS session it would run over TCP *inside* that WebSocket:
//! TLS 1.3, our CA only, ALPN `infraternal/1`, its host certificate, the
//! enrolled server name and the [`ServerLeafFloor`]. The outer HTTPS session
//! is plain transport. Whoever terminates it (the server itself, a reverse
//! proxy, or a relay holding a publicly trusted certificate for the name) only
//! forwards leg-B ciphertext it cannot read, change or answer for the server.
//!
//! The WebSocket carries the inner TLS bytes in binary messages
//! ([`WebSocketCarrier`]); the server's `/remote/agent` route uses the same
//! adapter on its side.

use crate::remote_tls::{self, Carrier, Identity, TcpTls};
use bytes::Bytes;
use futures_util::{Sink, Stream};
use infraternal_link::public_https;
use infraternal_plugin_remote::server_leaf_floor::ServerLeafFloor;
use openssl::x509::X509;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    time::{Instant, Interval, MissedTickBehavior},
};
#[cfg(test)]
use tokio_openssl::SslStream;
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{self, Message, client::IntoClientRequest, protocol::WebSocketConfig},
};
use url::Url;

/// The last address each origin resolved to.
#[path = "remote_websocket_addresses.rs"]
mod addresses;

const HANDSHAKE: Duration = Duration::from_secs(5);
/// How often an idle link sends a WebSocket ping, so proxies that close idle
/// upgraded connections (often after 60 s) keep it open. This is the link's
/// only timer, as before #559.
const KEEPALIVE: Duration = Duration::from_secs(25);
const WS_PATH: &str = "/remote/agent";
/// Largest WebSocket message either end of the link sends or accepts.
///
/// Inner TLS writes are smaller than this limit. Capping the message and
/// frame sizes bounds how much an unauthenticated peer can make us buffer.
pub const CARRIER_MESSAGE_MAX: usize = 64 * 1024;
/// The HTTP header a server sets on its refusal when it cannot admit a device link yet.
pub const NOT_READY_HEADER: &str = "x-infraternal-not-ready";
/// The header value that names unfinished device connections, distinguishing this refusal
/// from an ordinary 503 from a proxy or an unavailable server.
pub const NOT_READY_VALUE: &str = "device-connections";

/// The WebSocket settings both ends of the link use.
#[must_use]
pub fn carrier_config() -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(CARRIER_MESSAGE_MAX);
    config.max_frame_size = Some(CARRIER_MESSAGE_MAX);
    config
}

/// Public-origin preflight failures the enrolling command can explain without exposing IO details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightFailure {
    /// The invitation did not name a bare HTTPS origin.
    InvalidOrigin,
    /// DNS did not resolve the public origin.
    Dns,
    /// TCP 443 could not be reached.
    Connect,
    /// The public HTTPS certificate could not be verified.
    Tls,
    /// The app listener or its proxy did not complete a WebSocket upgrade.
    Upgrade,
    /// The server refused the upgrade because it has not set up its device connections yet:
    /// the CA has not been set up, so no TLS acceptor is available for the agent link.
    ServerNotReady,
    /// The upgraded route did not answer the infraternal agent link: no leg-B
    /// TLS listener behind it.
    Link,
}

/// On-demand liveness probe attached to a live [`WebSocketCarrier`] (#580).
///
/// Causes no periodic idle wakeups: a caller invokes [`Self::ping_within`] only
/// after a host network-change event. That queues one WebSocket `Ping` frame on
/// the carrier, wakes the carrier's read task to flush it, and waits up to the
/// caller's deadline for a `Pong` or any inbound binary frame from the server.
#[derive(Clone, Default)]
pub struct WebSocketProbe {
    inner: Arc<ProbeState>,
}

/// Shared state between a [`WebSocketProbe`] and its [`WebSocketCarrier`].
struct ProbeState {
    /// Set when a caller requests one immediate WebSocket `Ping`.
    ping_requested: AtomicBool,
    /// Monotonic counter incremented when the carrier reads a `Pong` or `Binary` frame.
    ///
    /// Stored in a `watch` channel so an answer arriving between snapshot and
    /// await can never be lost across worker threads.
    answered: watch::Sender<u64>,
    /// Waker of the carrier's `poll_read` task so a probe flushes even while idle.
    reader_waker: Mutex<Option<Waker>>,
}

impl Default for ProbeState {
    fn default() -> Self {
        let (answered, _) = watch::channel(0);
        Self {
            ping_requested: AtomicBool::new(false),
            answered,
            reader_waker: Mutex::new(None),
        }
    }
}

impl WebSocketProbe {
    /// Send one WebSocket `Ping` on the carrier and return `true` if a `Pong` or
    /// any server data frame arrives within `deadline`.
    pub async fn ping_within(&self, deadline: Duration) -> bool {
        let mut rx = self.inner.answered.subscribe();
        let before = *rx.borrow_and_update();
        // Subscribe and snapshot `before` before waking the carrier so a fast
        // Pong arriving on another thread is stored in `watch` and never lost.
        self.inner.ping_requested.store(true, Ordering::Release);
        if let Some(waker) = self
            .inner
            .reader_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            waker.wake();
        }
        tokio::time::timeout(deadline, rx.wait_for(|&count| count != before))
            .await
            .is_ok_and(|res| res.is_ok())
    }

    /// Record the carrier's current read waker so a future probe can wake it.
    fn register_waker(&self, waker: &Waker) {
        let mut slot = self
            .inner
            .reader_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !slot.as_ref().is_some_and(|saved| saved.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }

    /// Take a pending probe ping request, if any.
    fn take_ping_request(&self) -> bool {
        self.inner.ping_requested.swap(false, Ordering::AcqRel)
    }

    /// Record that the server answered (a `Pong` or any `Binary` frame arrived).
    fn record_answer(&self) {
        self.inner.answered.send_modify(|count| {
            *count = count.wrapping_add(1);
        });
    }
}

/// A WebSocket used as an ordered byte stream: every write becomes one binary
/// message, and reads return the bytes of the binary messages in order.
///
/// It is the [`Carrier`] the inner leg-B TLS session runs on, on both ends of
/// the HTTPS link. While a read waits it also sends a ping every
/// [`KEEPALIVE`]; pings from the peer are answered by the WebSocket layer
/// itself. A text message is a protocol error, and a close ends the stream.
/// Writes are buffered until `poll_flush`, which the TLS channel calls after
/// every frame, so one frame can share a TCP segment.
pub struct WebSocketCarrier<T> {
    /// The upgraded WebSocket.
    socket: WebSocketStream<T>,
    /// The unread rest of the last binary message.
    pending: Bytes,
    /// Ticks every [`KEEPALIVE`] while reads wait.
    keepalive: Option<Interval>,
    /// Optional on-demand network-change liveness probe (#580).
    probe: Option<WebSocketProbe>,
    /// A keepalive ping is due but the socket could not take it yet.
    ping_due: bool,
    /// A ping was queued from the read side and still has to be flushed.
    ping_unflushed: bool,
    /// The peer closed the WebSocket: reads return end of stream.
    finished: bool,
}

impl<T> WebSocketCarrier<T> {
    /// Use an upgraded WebSocket as a byte carrier.
    ///
    /// Must be created inside the Tokio runtime (it holds the keepalive timer).
    pub fn new(socket: WebSocketStream<T>) -> Self {
        let mut keepalive = tokio::time::interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
        keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut carrier = Self::without_keepalive(socket);
        carrier.keepalive = Some(keepalive);
        carrier
    }

    /// Attach an on-demand liveness probe to this carrier (#580).
    #[must_use]
    pub fn with_probe(mut self, probe: WebSocketProbe) -> Self {
        self.probe = Some(probe);
        self
    }

    /// Carry bytes and answer WebSocket pings without scheduling any local keepalive.
    pub fn without_keepalive(socket: WebSocketStream<T>) -> Self {
        Self {
            socket,
            pending: Bytes::new(),
            keepalive: None,
            probe: None,
            ping_due: false,
            ping_unflushed: false,
            finished: false,
        }
    }

    /// The WebSocket this carrier wraps, for its owner's bookkeeping.
    pub fn get_mut(&mut self) -> &mut WebSocketStream<T> {
        &mut self.socket
    }
}

/// Map a WebSocket error to the IO error the TLS layer above understands.
fn carrier_error(error: tungstenite::Error) -> io::Error {
    match error {
        tungstenite::Error::Io(error) => error,
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            io::ErrorKind::BrokenPipe.into()
        }
        _ => io::ErrorKind::InvalidData.into(),
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> WebSocketCarrier<T> {
    /// Queue and flush a keepalive ping when its timer is due. Never blocks
    /// the read: a socket that cannot take the ping yet keeps it due.
    fn poll_keepalive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self
            .probe
            .as_ref()
            .is_some_and(WebSocketProbe::take_ping_request)
        {
            self.ping_due = true;
        }
        if self
            .keepalive
            .as_mut()
            .is_some_and(|timer| timer.poll_tick(cx).is_ready())
        {
            self.ping_due = true;
        }
        let mut socket = Pin::new(&mut self.socket);
        if self.ping_due
            && let Poll::Ready(ready) = socket.as_mut().poll_ready(cx)
        {
            ready.map_err(carrier_error)?;
            socket
                .as_mut()
                .start_send(Message::Ping(Bytes::new()))
                .map_err(carrier_error)?;
            self.ping_due = false;
            self.ping_unflushed = true;
        }
        if self.ping_unflushed
            && let Poll::Ready(flushed) = socket.poll_flush(cx)
        {
            flushed.map_err(carrier_error)?;
            self.ping_unflushed = false;
        }
        Ok(())
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketCarrier<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let count = buf.remaining().min(this.pending.len());
                buf.put_slice(&this.pending.split_to(count));
                return Poll::Ready(Ok(()));
            }
            if this.finished || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(probe) = &this.probe {
                probe.register_waker(cx.waker());
            }
            this.poll_keepalive(cx)?;
            match ready!(Pin::new(&mut this.socket).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => {
                    if let Some(probe) = &this.probe {
                        probe.record_answer();
                    }
                    this.pending = data;
                }
                Some(Ok(Message::Pong(_))) => {
                    if let Some(probe) = &this.probe {
                        probe.record_answer();
                    }
                }
                // Answered (pings) by the WebSocket layer.
                Some(Ok(Message::Ping(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => this.finished = true,
                Some(Ok(Message::Text(_))) => {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                Some(Err(error)) => return Poll::Ready(Err(carrier_error(error))),
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WebSocketCarrier<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut socket = Pin::new(&mut self.get_mut().socket);
        ready!(socket.as_mut().poll_ready(cx)).map_err(carrier_error)?;
        let count = data.len().min(CARRIER_MESSAGE_MAX);
        socket
            .start_send(Message::Binary(Bytes::copy_from_slice(&data[..count])))
            .map_err(carrier_error)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(carrier_error)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_close(cx)
            .map_err(carrier_error)
    }
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> WebSocketCarrier<T> {
    /// Box this carrier for [`remote_tls::dial_over`] or
    /// [`remote_tls::accept_over`].
    pub fn into_carrier(self) -> Carrier {
        Carrier::Tunnel(Box::new(self))
    }
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "remote HTTPS agent link refused",
    )
}

/// Use public TLS for the carrier. The inner handshake still authenticates leg B.
fn https_connector(root: Option<&X509>, system_roots: bool) -> io::Result<public_https::Connector> {
    if system_roots {
        public_https::public([], true)
    } else {
        let root = root
            .ok_or_else(refused)?
            .to_der()
            .map_err(io::Error::other)?;
        public_https::pinned(root.into(), true)
    }
}

fn origin(value: &str) -> io::Result<(Url, String, u16)> {
    let parsed = Url::parse(value).map_err(|_| refused())?;
    let host = parsed.host_str().ok_or_else(refused)?.to_owned();
    let port = parsed.port_or_known_default().ok_or_else(refused)?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(refused());
    }
    Ok((parsed, host, port))
}

/// How the infraternal agent judges the server on the HTTPS link: exactly
/// the trust of its direct leg-B dials.
pub struct ServerTrust<'a> {
    /// The enrolled CA roots.
    pub roots: &'a [X509],
    /// The server name its leaf must carry.
    pub server_name: &'a str,
    /// The newest server leaf this enrollment accepted; refuses older ones.
    pub floor: &'a ServerLeafFloor,
}

/// Dial the public app origin and run the leg-B mutual TLS session inside
/// its WebSocket, presenting `identity` and checking the server against
/// `server`.
///
/// The returned channel is the same type the direct TCP fallback returns,
/// and nothing has been sent on it yet. Round trips after the WebSocket
/// upgrade: one (the inner TLS 1.3 handshake); the first protocol frame
/// leaves with the agent's TLS Finished.
/// # Errors
/// Returns an error if outer TLS, the upgrade, the inner handshake (chain,
/// name, ALPN, client certificate) or the floor refuses. A server leaf the
/// floor refuses is `InvalidData`, as on the direct dials.
pub async fn connect(
    public_origin: &str,
    identity: &Identity,
    https_root: Option<&X509>,
    https_system_roots: bool,
    server: &ServerTrust<'_>,
) -> io::Result<TcpTls> {
    let (channel, _, _) = connect_probed(
        public_origin,
        identity,
        https_root,
        https_system_roots,
        server,
    )
    .await?;
    Ok(channel)
}

/// Same as [`connect`], also returning a [`WebSocketProbe`] for on-demand
/// network-change liveness checks without periodic idle wakeups (#580) and
/// the outer HTTPS notice when it used a classical key exchange.
/// # Errors
/// Returns the same errors as [`connect`].
pub async fn connect_probed(
    public_origin: &str,
    identity: &Identity,
    https_root: Option<&X509>,
    https_system_roots: bool,
    server: &ServerTrust<'_>,
) -> io::Result<(TcpTls, WebSocketProbe, Option<&'static str>)> {
    let (socket, https_notice) = upgraded(public_origin, WS_PATH, https_root, https_system_roots)
        .await
        .map_err(preflight_io)?;
    let config = remote_tls::client_config(identity, server.roots).map_err(|error| {
        io::Error::new(
            error.kind(),
            "Check that this host's saved enrollment is readable and belongs to this account.",
        )
    })?;
    let probe = WebSocketProbe::default();
    let connection = remote_tls::dial_over(
        WebSocketCarrier::new(socket)
            .with_probe(probe.clone())
            .into_carrier(),
        server.server_name,
        &config,
    )
    .await
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            "The server could not verify the host link, or the connection was interrupted. Ask the server administrator to check the enrollment and HTTPS link log.",
        )
    })?;
    // Dropping a refused connection closes it before any frame is sent.
    let leaf = connection
        .peer_leaf
        .as_ref()
        .and_then(|leaf| leaf.to_der().ok())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    server.floor.admit(&leaf).map_err(|error| {
        io::Error::new(
            error.kind(),
            "The server offered an older certificate. Ask the server administrator to check the server's certificate and clock.",
        )
    })?;
    Ok((connection.channel, probe, https_notice))
}

/// Prove that the target can complete the app's WebSocket route and that a
/// leg-B TLS listener answers inside it.
///
/// No identity is sent and nothing is trusted during preflight (see
/// [`remote_tls::probe_over`]); the real link checks the server fully.
/// # Errors
/// Returns a classified error when DNS, TCP, TLS, upgrade, or the inner
/// listener check fails.
pub async fn preflight(
    public_origin: &str,
    https_root: Option<&X509>,
    https_system_roots: bool,
) -> Result<(), PreflightFailure> {
    let (socket, _) = upgraded(public_origin, WS_PATH, https_root, https_system_roots).await?;
    let host = origin(public_origin)
        .map(|(_, host, _)| host)
        .map_err(|_| PreflightFailure::InvalidOrigin)?;
    remote_tls::probe_over(WebSocketCarrier::new(socket).into_carrier(), &host)
        .await
        .map_err(|_| PreflightFailure::Link)
}

/// The IO error a link attempt reports for a preflight-stage failure.
fn preflight_io(error: PreflightFailure) -> io::Error {
    let (kind, advice) = match error {
        PreflightFailure::InvalidOrigin => (
            io::ErrorKind::InvalidInput,
            "Check the server address used to enroll this host.",
        ),
        PreflightFailure::Dns => (
            io::ErrorKind::AddrNotAvailable,
            "Check that this host can resolve the server's name.",
        ),
        PreflightFailure::Connect => (
            io::ErrorKind::NotConnected,
            "Check that this host can reach the server over HTTPS.",
        ),
        PreflightFailure::Tls => (
            io::ErrorKind::PermissionDenied,
            "Ask the server administrator to check the public HTTPS certificate and its chain.",
        ),
        PreflightFailure::Upgrade | PreflightFailure::Link => (
            io::ErrorKind::InvalidData,
            "Ask the server administrator to check that its HTTPS listener and proxy accept WebSocket upgrades at /remote/agent.",
        ),
        PreflightFailure::ServerNotReady => (
            io::ErrorKind::NotConnected,
            "Finish setting up device connections in the browser, then try again.",
        ),
    };
    io::Error::new(kind, advice)
}

/// Open an HTTP/1.1 WebSocket byte carrier on the enrolled public HTTPS origin.
/// # Errors
/// Reports an invalid origin, failed dial, untrusted HTTPS certificate or refused upgrade.
pub async fn open_carrier(
    public_origin: &str,
    path: &str,
    https_root: Option<&X509>,
    https_system_roots: bool,
) -> io::Result<impl AsyncRead + AsyncWrite + Send + Unpin + use<>> {
    upgraded(public_origin, path, https_root, https_system_roots)
        .await
        .map(|(socket, _)| WebSocketCarrier::new(socket))
        .map_err(preflight_io)
}

/// Open the web port's `/remote/agent` WebSocket for certificate recovery.
///
/// The server tells the certificate-free recovery handshake apart from an
/// ordinary link inside the same route, so a device with no direct listener
/// recovers through the port it links on (D237 Q17e, #1053). The outer HTTPS
/// trust is the link's; the recovery handshake inside checks the server itself.
/// # Errors
/// Reports an invalid origin, failed dial, untrusted HTTPS certificate or refused upgrade.
pub async fn recovery_carrier(
    public_origin: &str,
    https_root: Option<&X509>,
    https_system_roots: bool,
) -> io::Result<Carrier> {
    upgraded(public_origin, WS_PATH, https_root, https_system_roots)
        .await
        .map(|(socket, _)| WebSocketCarrier::new(socket).into_carrier())
        .map_err(preflight_io)
}

/// Where each origin last resolved to, shared by every link over the public origin.
static LAST_ADDRESSES: std::sync::LazyLock<addresses::Addresses> =
    std::sync::LazyLock::new(addresses::Addresses::default);

/// Dial the origin, complete the outer TLS session and the WebSocket upgrade.
async fn upgraded(
    public_origin: &str,
    path: &str,
    root: Option<&X509>,
    system_roots: bool,
) -> Result<(WebSocketStream<public_https::Stream>, Option<&'static str>), PreflightFailure> {
    let (mut url, host, port) =
        origin(public_origin).map_err(|_| PreflightFailure::InvalidOrigin)?;
    let connector = https_connector(root, system_roots).map_err(|_| PreflightFailure::Tls)?;
    infraternal_plugin_api::startup::mark(infraternal_plugin_api::startup::Step::ServerDial);
    // The address reached last stands in while the resolver cannot say, as right after a
    // wake (#580).
    // A URL writes an IPv6 literal in brackets; the lookup takes it without.
    let name = host.trim_matches(['[', ']']).to_owned();
    let addresses = LAST_ADDRESSES
        .resolve(
            &host,
            port,
            // One family at a time: a slow answer for one must not hold up the dial.
            async move {
                infraternal_plugin_api::name_lookup::lookup(&name, port)
                    .await
                    .map(Vec::into_iter)
            },
            HANDSHAKE,
        )
        .await
        .ok_or(PreflightFailure::Dns)?;
    // One address may stay silent, and the family that was late for the lookup may be
    // the one that answers.
    let name = host.trim_matches(['[', ']']);
    let dial = infraternal_plugin_api::name_lookup::connect(name, port, &addresses);
    let (stream, address) = tokio::time::timeout(HANDSHAKE, dial)
        .await
        .map_err(|_| PreflightFailure::Connect)?
        .map_err(|failure| {
            LAST_ADDRESSES.failed(&host, port, &failure.refused);
            PreflightFailure::Connect
        })?;
    // From here on only the address that connected is judged.
    let addresses = [address];
    stream
        .set_nodelay(true)
        .map_err(|_| PreflightFailure::Connect)?;
    remote_tls::bound_silence(&stream);
    let tls = tokio::time::timeout(HANDSHAKE, public_https::connect(&connector, &host, stream))
        .await
        .map_err(|_| PreflightFailure::Tls)?
        .map_err(|_| {
            // Something answered there and it is not this server.
            LAST_ADDRESSES.failed(&host, port, &addresses);
            PreflightFailure::Tls
        })?;
    let https_notice = public_https::notice(tls.get_ref().1);
    LAST_ADDRESSES.reached(&host, port, &addresses);
    url.set_scheme("wss")
        .map_err(|()| PreflightFailure::InvalidOrigin)?;
    url.set_path(path);
    url.set_query(None);
    let request = url
        .as_str()
        .into_client_request()
        .map_err(|_| PreflightFailure::InvalidOrigin)?;
    let (socket, _) = tokio::time::timeout(
        HANDSHAKE,
        client_async_with_config(request, tls, Some(carrier_config())),
    )
    .await
    .map_err(|_| PreflightFailure::Upgrade)?
    .map_err(upgrade_failure)?;
    Ok((socket, https_notice))
}

/// Classify a failed outer WebSocket upgrade. The server's 503 carrying
/// [`NOT_READY_HEADER`] means its device connections are not set up yet; every other
/// failure is an ordinary upgrade refusal.
fn upgrade_failure(error: tungstenite::Error) -> PreflightFailure {
    if let tungstenite::Error::Http(response) = error
        && response.status() == tungstenite::http::StatusCode::SERVICE_UNAVAILABLE
        && response
            .headers()
            .get(NOT_READY_HEADER)
            .and_then(|value| value.to_str().ok())
            == Some(NOT_READY_VALUE)
    {
        return PreflightFailure::ServerNotReady;
    }
    PreflightFailure::Upgrade
}

#[cfg(test)]
mod tests {
    //! The byte carrier over a real in-memory WebSocket pair.
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use openssl::ssl::SslMethod;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::protocol::Role;

    /// J1481: the dial remembers an address that completed the outer TLS handshake, and
    /// forgets it when something there answers and fails it.
    #[tokio::test]
    async fn the_dial_keeps_and_forgets_addresses() {
        use crate::remote_tls::tests::{leaf, root};
        let ca = root();
        let server = leaf(&ca, true);
        let mut acceptor =
            openssl::ssl::SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_private_key(&server.key).unwrap();
        acceptor.set_certificate(&server.certificate).unwrap();
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("https://localhost:{port}/");
        // The first connection completes TLS and then ends; the second is not TLS at all.
        let serve = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
            let mut tls = SslStream::new(ssl, socket).unwrap();
            Pin::new(&mut tls).accept().await.unwrap();
            drop(tls);
            let (socket, _) = listener.accept().await.unwrap();
            drop(socket);
        });
        let remembered = || {
            let failing = std::future::ready(Err::<std::vec::IntoIter<_>, _>(io::Error::from(
                io::ErrorKind::NotFound,
            )));
            LAST_ADDRESSES.resolve("localhost", port, failing, HANDSHAKE)
        };
        let trusted = Some(&ca.certificate);

        let first = upgraded(&origin, "/remote/agent", trusted, false).await;
        assert!(matches!(first, Err(PreflightFailure::Upgrade)), "{first:?}");
        // The address that connected, not every address the name has.
        let connected = SocketAddr::from(([127, 0, 0, 1], port));
        assert_eq!(remembered().await, Some(vec![connected]));

        let second = upgraded(&origin, "/remote/agent", trusted, false).await;
        assert!(matches!(second, Err(PreflightFailure::Tls)), "{second:?}");
        assert_eq!(remembered().await, None);
        serve.await.unwrap();
    }

    /// J1495-7: the dial asks each address family on its own, and when no address that
    /// came in time accepts, it connects over the family that came late.
    #[tokio::test]
    async fn the_dial_reaches_the_family_that_came_late() {
        use infraternal_plugin_api::name_lookup::test_names;
        let host = "late4.websocket.names.test";
        let both = [Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()];
        test_names::answer_for(host, &both, Duration::from_millis(400), Duration::ZERO);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{host}:{}/", listener.local_addr().unwrap().port());
        let serve = tokio::spawn(async move { drop(listener.accept().await.unwrap()) });
        let ca = crate::remote_tls::tests::root();
        let ran = upgraded(&origin, "/remote/agent", Some(&ca.certificate), false).await;
        // Past the TCP connect: the server answered and was no TLS server.
        assert!(matches!(ran, Err(PreflightFailure::Tls)), "{ran:?}");
        serve.await.unwrap();
    }

    /// J1495-7: an address that refuses the connection is forgotten.
    #[tokio::test]
    async fn the_dial_forgets_an_address_that_refuses() {
        use infraternal_plugin_api::name_lookup::test_names;
        let host = "refused.websocket.names.test";
        test_names::answer_for(host, &[], Duration::ZERO, Duration::ZERO);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refusing = listener.local_addr().unwrap();
        drop(listener);
        let port = refusing.port();
        LAST_ADDRESSES.reached(host, port, &[refusing]);
        let origin = format!("https://{host}:{port}/");
        let ca = crate::remote_tls::tests::root();
        let ran = upgraded(&origin, "/remote/agent", Some(&ca.certificate), false).await;
        assert!(matches!(ran, Err(PreflightFailure::Connect)), "{ran:?}");
        let failing = std::future::ready(Err::<std::vec::IntoIter<_>, _>(io::Error::from(
            io::ErrorKind::NotFound,
        )));
        let kept = LAST_ADDRESSES.resolve(host, port, failing, HANDSHAKE).await;
        assert_eq!(kept, None);
    }

    /// The HTTPS link's socket has the same limits on silence as the direct TCP link, so
    /// a link whose address went away does not wait for the kernel's retry limit (#580).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_https_link_bounds_its_silence() {
        use crate::remote_tls::tests::{leaf, root};
        use nix::sys::socket::{getsockopt, sockopt};
        let ca = root();
        let server = leaf(&ca, true);
        let mut acceptor =
            openssl::ssl::SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_private_key(&server.key).unwrap();
        acceptor.set_certificate(&server.certificate).unwrap();
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
            let mut tls = SslStream::new(ssl, socket).unwrap();
            Pin::new(&mut tls).accept().await.unwrap();
            tokio_tungstenite::accept_async(tls).await.unwrap()
        });
        let origin = format!("https://localhost:{port}/");
        let (link, _) = upgraded(&origin, "/remote/agent", Some(&ca.certificate), false)
            .await
            .unwrap();
        let (socket, _) = link.get_ref().get_ref();
        assert!(getsockopt(socket, sockopt::KeepAlive).unwrap());
        assert_eq!(getsockopt(socket, sockopt::TcpKeepIdle).unwrap(), 30);
        assert_eq!(getsockopt(socket, sockopt::TcpKeepInterval).unwrap(), 10);
        assert_eq!(getsockopt(socket, sockopt::TcpKeepCount).unwrap(), 3);
        assert_eq!(getsockopt(socket, sockopt::TcpUserTimeout).unwrap(), 60_000);
        serve.await.unwrap();
    }

    /// A connected client/server WebSocket pair over an in-memory pipe.
    async fn pair() -> (
        WebSocketStream<tokio::io::DuplexStream>,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (client, server) = tokio::io::duplex(1 << 20);
        (
            WebSocketStream::from_raw_socket(client, Role::Client, Some(carrier_config())).await,
            WebSocketStream::from_raw_socket(server, Role::Server, Some(carrier_config())).await,
        )
    }

    /// Bytes cross in order in both directions, a large write is split into
    /// messages no larger than [`CARRIER_MESSAGE_MAX`], and small reads take
    /// a message in pieces without losing any byte.
    #[tokio::test]
    async fn bytes_cross_in_order_and_large_writes_are_split() {
        let (client, server) = pair().await;
        let mut client = WebSocketCarrier::new(client);
        let mut server = WebSocketCarrier::new(server);
        let large: Vec<u8> = (0..200_000u32)
            .map(|value| value.to_le_bytes()[0])
            .collect();
        let writer = {
            let large = large.clone();
            tokio::spawn(async move {
                client.write_all(&large).await.unwrap();
                client.flush().await.unwrap();
                client
            })
        };
        let mut received = vec![0; large.len()];
        let mut small = [0; 7];
        let first = server.read(&mut small).await.unwrap();
        received[..first].copy_from_slice(&small[..first]);
        server.read_exact(&mut received[first..]).await.unwrap();
        assert_eq!(received, large);
        let mut client = writer.await.unwrap();
        server.write_all(b"back").await.unwrap();
        server.flush().await.unwrap();
        let mut back = [0; 4];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"back");
    }

    /// The raw messages a carrier writes are binary and bounded.
    #[tokio::test]
    async fn messages_are_binary_and_bounded() {
        let (client, mut server) = pair().await;
        let mut client = WebSocketCarrier::new(client);
        client
            .write_all(&vec![1; 3 * CARRIER_MESSAGE_MAX])
            .await
            .unwrap();
        client.flush().await.unwrap();
        for _ in 0..3 {
            let Some(Ok(Message::Binary(data))) = server.next().await else {
                panic!("expected a binary message");
            };
            assert_eq!(data.len(), CARRIER_MESSAGE_MAX);
        }
    }

    /// Preflight failures give the operator a concrete action for each connection stage.
    #[test]
    fn preflight_advice_names_the_failing_stage() {
        for (stage, kind, advice) in [
            (
                PreflightFailure::InvalidOrigin,
                io::ErrorKind::InvalidInput,
                "server address",
            ),
            (
                PreflightFailure::Dns,
                io::ErrorKind::AddrNotAvailable,
                "resolve the server's name",
            ),
            (
                PreflightFailure::Connect,
                io::ErrorKind::NotConnected,
                "reach the server over HTTPS",
            ),
            (
                PreflightFailure::Tls,
                io::ErrorKind::PermissionDenied,
                "certificate and its chain",
            ),
            (
                PreflightFailure::Upgrade,
                io::ErrorKind::InvalidData,
                "WebSocket upgrades at /remote/agent",
            ),
            (
                PreflightFailure::ServerNotReady,
                io::ErrorKind::NotConnected,
                "Finish setting up device connections in the browser",
            ),
        ] {
            let error = preflight_io(stage);
            assert_eq!(error.kind(), kind);
            assert!(error.to_string().contains(advice));
        }
    }

    /// Only the server's marked 503 means unfinished device connections; a plain 503,
    /// a 503 with a different marker value, or another HTTP refusal stays an ordinary
    /// upgrade failure.
    #[test]
    fn upgrade_failure_recognizes_only_the_marked_not_ready_answer() {
        let response = |status: u16, marker: Option<&str>| {
            let mut builder = tungstenite::http::Response::builder().status(status);
            if let Some(value) = marker {
                builder = builder.header(NOT_READY_HEADER, value);
            }
            tungstenite::Error::Http(Box::new(builder.body(None).unwrap()))
        };
        assert_eq!(
            upgrade_failure(response(503, Some(NOT_READY_VALUE))),
            PreflightFailure::ServerNotReady
        );
        assert_eq!(
            upgrade_failure(response(503, None)),
            PreflightFailure::Upgrade
        );
        assert_eq!(
            upgrade_failure(response(503, Some("other"))),
            PreflightFailure::Upgrade
        );
        assert_eq!(
            upgrade_failure(response(503, Some("device-connections-extra"))),
            PreflightFailure::Upgrade
        );
        assert_eq!(
            upgrade_failure(response(502, Some(NOT_READY_VALUE))),
            PreflightFailure::Upgrade
        );
    }

    /// A close ends the stream; a text message is a protocol error.
    #[tokio::test]
    async fn close_is_end_of_stream_and_text_is_refused() {
        let (client, mut server) = pair().await;
        let mut client = WebSocketCarrier::new(client);
        server.send(Message::Close(None)).await.unwrap();
        let mut byte = [0; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);

        let (client, mut server) = pair().await;
        let mut client = WebSocketCarrier::new(client);
        server.send(Message::Text("x".into())).await.unwrap();
        assert_eq!(
            client.read(&mut byte).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// An idle read sends a ping every [`KEEPALIVE`] and nothing before it.
    #[tokio::test(start_paused = true)]
    async fn idle_reads_send_keepalive_pings() {
        let (client, mut server) = pair().await;
        let mut client = WebSocketCarrier::new(client);
        let reader = tokio::spawn(async move {
            let mut byte = [0; 1];
            client.read(&mut byte).await.map(|_| byte[0])
        });
        let early = tokio::time::timeout(
            KEEPALIVE.saturating_sub(Duration::from_secs(1)),
            server.next(),
        )
        .await;
        assert!(early.is_err(), "no ping before the keepalive interval");
        let Some(Ok(Message::Ping(_))) = server.next().await else {
            panic!("expected a keepalive ping");
        };
        server.send(Message::Binary(vec![7].into())).await.unwrap();
        assert_eq!(reader.await.unwrap().unwrap(), 7);
    }

    /// On-demand probe sends one WebSocket Ping with no periodic timer and
    /// succeeds when the peer answers Pong; fails at deadline when silent (#580).
    #[tokio::test]
    async fn probe_ping_answers_on_pong_and_times_out_when_silent() {
        let (client, mut server) = pair().await;
        let probe = WebSocketProbe::default();
        let mut client = WebSocketCarrier::without_keepalive(client).with_probe(probe.clone());
        let reader = tokio::spawn(async move {
            let mut byte = [0; 1];
            let _ = client.read(&mut byte).await;
        });
        let responder = tokio::spawn(async move {
            if let Some(Ok(Message::Ping(payload))) = server.next().await {
                let _ = server.send(Message::Pong(payload)).await;
            }
            server
        });
        assert!(probe.ping_within(Duration::from_secs(1)).await);
        let _server = responder.await.unwrap();
        // Now the server is silent (never reads or answers): probe times out.
        assert!(!probe.ping_within(Duration::from_millis(80)).await);
        reader.abort();
    }

    /// J1552 P1-1: a Pong recorded concurrently on another worker thread must
    /// never be lost between snapshot and await in `WebSocketProbe::ping_within`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn probe_ping_never_loses_concurrent_pong_on_multi_thread_runtime() {
        let probe = WebSocketProbe::default();
        for _ in 0..200 {
            let responder_probe = probe.clone();
            let responder = tokio::spawn(async move {
                while !responder_probe.take_ping_request() {
                    tokio::task::yield_now().await;
                }
                responder_probe.record_answer();
            });
            assert!(
                probe.ping_within(Duration::from_millis(200)).await,
                "concurrent Pong must wake ping_within without lost-wakeup timeout"
            );
            responder.await.unwrap();
        }
    }
}
