//! Authenticates dial-out TCP/TLS fallback before dispatching unchanged leg-B framing; callers recheck durable host admission [64][130], #78.
//!
//! The same mutual TLS also runs inside the HTTPS WebSocket fallback (#559):
//! a TLS session sits on a [`Carrier`], which is either the direct TCP socket
//! or a byte tunnel through another protocol. Whatever carries the bytes, the
//! handshake, the trust (our CA only), the ALPN and the checks are the same,
//! so a carrier that terminates its own TLS (a reverse proxy) only ever sees
//! leg-B ciphertext.

use crate::channel::Channel;
use infraternal_plugin_api::tls_hybrid;
use openssl::{
    pkey::{PKey, Private},
    x509::X509,
};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use std::{
    cell::RefCell,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// An ordered, reliable byte stream that is not a TCP socket, such as the
/// HTTPS WebSocket adapter, boxed so one [`TcpTls`] type serves every path.
pub trait Tunnel: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Tunnel for T {}

/// What a leg-B TLS session runs on.
///
/// The TCP fallback keeps static dispatch (one `match` per read or write);
/// only a tunnel pays a virtual call, which is small next to the TLS record
/// work and the tunnel's own framing.
pub enum Carrier {
    /// The direct TCP/TLS fallback socket.
    Tcp(tokio::net::TcpStream),
    /// A byte tunnel through another protocol (#559).
    Tunnel(Box<dyn Tunnel>),
}

impl AsyncRead for Carrier {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_read(cx, buf),
            Self::Tunnel(tunnel) => Pin::new(tunnel.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Carrier {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_write(cx, data),
            Self::Tunnel(tunnel) => Pin::new(tunnel.as_mut()).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_flush(cx),
            Self::Tunnel(tunnel) => Pin::new(tunnel.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_shutdown(cx),
            Self::Tunnel(tunnel) => Pin::new(tunnel.as_mut()).poll_shutdown(cx),
        }
    }
}

/// The TLS stream every leg-B fallback channel holds.
type Stream = tokio_rustls::TlsStream<Carrier>;

/// Shared private TLS server settings for new TCP and WebSocket handshakes.
pub type ServerConfig = Arc<rustls::ServerConfig>;

/// Shared private TLS client settings for a single pinned deployment.
pub type ClientConfig = Arc<rustls::ClientConfig>;

/// Configured public identity plus process-local private key; no Debug or serialization.
pub struct Identity {
    /// Public endpoint certificate, with the appropriate client/server EKU.
    pub certificate: X509,
    /// Locally supplied private key, never sent to the peer.
    pub key: PKey<Private>,
}

/// Verified peer fingerprint is still subject to durable host revocation admission.
pub struct Connection {
    /// Authenticated full-duplex framing channel.
    pub channel: TcpTls,
    /// SHA256 of the exact leaf DER, for the server authority ledger.
    pub peer_fingerprint: [u8; 32],
    /// The server's verified leaf on a dialed connection, which the
    /// infraternal agent checks against its
    /// [`crate::server_leaf_floor::ServerLeafFloor`] before using the channel.
    /// `None` on accepted connections: the server keeps one `Connection` per
    /// TCP host link and needs only the fingerprint, so it does not retain a
    /// parsed certificate per host.
    pub peer_leaf: Option<X509>,
}

/// A TLS exchange that cannot enter ordinary host admission or control dispatch.
pub struct RecoveryConnection {
    /// Restricted raw channel used only by the recovery request parser.
    pub channel: TcpTls,
    /// The server's verified leaf on a dialed recovery connection (`None` on
    /// the accepting side, where the peer sends no certificate).
    pub server_leaf: Option<X509>,
}

/// The selected ALPN determines which single purpose may use an accepted TLS socket.
pub enum AcceptedConnection {
    /// Ordinary mTLS host transport with its verified leaf fingerprint.
    Host(Connection),
    /// Server-authenticated recovery exchange without a client certificate.
    Recovery(RecoveryConnection),
}

/// Full-duplex TLS channel over a [`Carrier`]. Reader and writer retain TLS state across readiness waits.
/// Cancelling a partial frame write requires retiring the entire connection.
pub struct TcpTls {
    retired: tokio::sync::watch::Sender<bool>,
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<Stream>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<Stream>>,
}
// A TLS frame may be partially accepted before a caller cancels its future.
// The guard makes such cancellation terminal; no suffix can be replaced by
// another frame. Waiting for the serialized writer alone has no such effect.
struct RetireOnDrop<'a> {
    retired: &'a tokio::sync::watch::Sender<bool>,
    complete: bool,
}
impl Drop for RetireOnDrop<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.retired.send_replace(true);
        }
    }
}
fn closed() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}
impl Channel for TcpTls {
    fn frame_timeout(&self) -> Option<std::time::Duration> {
        Some(HANDSHAKE)
    }
    fn retire(&self) {
        self.retired.send_replace(true);
    }
    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        use tokio::io::AsyncReadExt;
        let mut retired = self.retired.subscribe();
        if *retired.borrow() {
            return Err(closed());
        }
        // Retirement wakes both directions. Healthy idle reads have no timer.
        tokio::select! {
            biased;
            _ = retired.changed() => Err(closed()),
            result = async { self.reader.lock().await.read(bytes).await } => result,
        }
    }
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let mut retired = self.retired.subscribe();
        if *retired.borrow() {
            return Err(closed());
        }
        let mut writer = tokio::select! {
            biased;
            _ = retired.changed() => return Err(closed()),
            writer = self.writer.lock() => writer,
        };
        let mut guard = RetireOnDrop {
            retired: &self.retired,
            complete: false,
        };
        let result = tokio::select! {
            biased;
            _ = retired.changed() => Err(closed()),
            // The flush is free on TCP; a tunnel may buffer until it, so
            // every frame leaves before the write reports success.
            result = tokio::time::timeout(HANDSHAKE, async {
                writer.write_all(bytes).await?;
                writer.flush().await
            }) => {
                result.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            }
        };
        guard.complete = result.is_ok();
        result
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "remote infraternal agent transport refused",
    )
}

/// The authenticated leg-B ALPN.
const PROTOCOL: &[u8] = infraternal_link::quic::ALPN;
/// The certificate-free recovery protocol (#285). It may only ever reach the recovery service.
const RECOVERY_PROTOCOL: &[u8] = b"infraternal/remote-recovery/1";
const HANDSHAKE: std::time::Duration = std::time::Duration::from_secs(5);

/// Bound one step of an outgoing dial. A step that runs out of time is a timeout,
/// never a refusal: only a refusal may start identity recovery (#580).
async fn within<T>(step: impl Future<Output = T>) -> io::Result<T> {
    tokio::time::timeout(HANDSHAKE, step)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the server did not answer in time"))
}

/// Preserve socket failures. Only protocol failures count as a TLS refusal.
pub(crate) fn handshake_failure(error: io::Error) -> io::Error {
    match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)) => {
            tls_hybrid::required()
        }
        Some(_) => denied(),
        None if error.kind() == io::ErrorKind::InvalidData => denied(),
        None => error,
    }
}

/// Convert the deployment CAs to the same bounded trust store as private QUIC.
fn roots_der(roots: &[X509]) -> io::Result<rustls::RootCertStore> {
    infraternal_link::quic::root_store(&super::remote_quic::certificates_der(roots)?)
}

/// Load the local leaf into AWS-LC. The temporary PKCS#8 copy is wiped after import.
pub(crate) fn certified_identity(
    identity: &Identity,
) -> io::Result<Arc<rustls::sign::SingleCertAndKey>> {
    let certificate = CertificateDer::from(identity.certificate.to_der().map_err(|_| denied())?);
    let document =
        zeroize::Zeroizing::new(identity.key.private_key_to_pkcs8().map_err(|_| denied())?);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(document.as_slice()));
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|_| denied())?;
    let key = rustls::sign::CertifiedKey::new(vec![certificate], signer);
    key.keys_match().map_err(|_| denied())?;
    Ok(Arc::new(rustls::sign::SingleCertAndKey::from(key)))
}

/// Build the private listener. Recovery may omit the client certificate;
/// dispatch still requires the exact ALPN and the appropriate certificate state.
fn server_settings(
    identity: &Identity,
    roots: &[X509],
    recovery: bool,
) -> io::Result<ServerConfig> {
    let provider = tls_hybrid::provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots_der(roots)?),
        provider.clone(),
    );
    let verifier = if recovery {
        verifier.allow_unauthenticated()
    } else {
        verifier
    };
    let verifier = verifier.build().map_err(|_| denied())?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| denied())?
        .with_client_cert_verifier(Arc::new(RecordRefusal(verifier)))
        .with_cert_resolver(certified_identity(identity)?);
    config.alpn_protocols = vec![PROTOCOL.to_vec()];
    if recovery {
        config.alpn_protocols.push(RECOVERY_PROTOCOL.to_vec());
    }
    // Every admission sees the leaf and verifies it against the current authority.
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// Build AWS-LC TLS 1.3 with mutual certificate verification.
/// # Errors
/// Refuses inconsistent identity, empty trust or unsupported TLS configuration.
pub fn server_config(identity: &Identity, roots: &[X509]) -> io::Result<ServerConfig> {
    server_settings(identity, roots, false)
}

/// Build the same TLS listener with one isolated recovery ALPN that permits no client leaf.
/// # Errors
/// Refuses inconsistent identity, empty trust or unsupported TLS configuration.
pub fn recovery_server_config(identity: &Identity, roots: &[X509]) -> io::Result<ServerConfig> {
    server_settings(identity, roots, true)
}

/// Create a connector for the ordinary or recovery ALPN and disable session resumption.
fn client_settings(
    roots: &[X509],
    identity: Option<&Identity>,
    alpn: &[u8],
) -> io::Result<ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(tls_hybrid::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| denied())?
        .with_root_certificates(roots_der(roots)?);
    let mut config = match identity {
        Some(identity) => builder.with_client_cert_resolver(certified_identity(identity)?),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// Build pinned trust and the local host identity for an outgoing connection.
/// # Errors
/// Refuses inconsistent identity, empty trust or unsupported TLS configuration.
pub fn client_config(identity: &Identity, roots: &[X509]) -> io::Result<ClientConfig> {
    client_settings(roots, Some(identity), PROTOCOL)
}

/// Build server-only trust for the recovery ALPN. This client sends no certificate.
/// # Errors
/// Refuses empty trust or unsupported TLS configuration.
pub fn recovery_client_config(roots: &[X509]) -> io::Result<ClientConfig> {
    client_settings(roots, None, RECOVERY_PROTOCOL)
}

/// Open a private TLS 1.3 connection over a TCP socket or an ordered carrier.
async fn connect_tls(carrier: Carrier, name: &str, config: &ClientConfig) -> io::Result<Stream> {
    let name = ServerName::try_from(name.to_owned()).map_err(|_| denied())?;
    within(TlsConnector::from(config.clone()).connect(name, carrier))
        .await?
        .map(Into::into)
        .map_err(handshake_failure)
}

/// Dial only an outgoing connection and verify the server name before exposing bytes.
/// # Errors
/// Fails as [`dial_over`] does, or with the TCP connect's own error or deadline.
pub async fn dial(
    address: SocketAddr,
    name: &str,
    config: &ClientConfig,
) -> io::Result<Connection> {
    dial_over(Carrier::Tcp(dial_socket(address).await?), name, config).await
}

/// Run mutual TLS over an existing carrier, checking name and deployment trust.
/// The HTTPS fallback uses it inside its WebSocket (#559).
/// # Errors
/// Refuses failed verification or reports the socket's error or handshake deadline.
pub async fn dial_over(
    carrier: Carrier,
    name: &str,
    config: &ClientConfig,
) -> io::Result<Connection> {
    finish(connect_tls(carrier, name, config).await?, true)
}

/// Enrollment preflight checks protocol reachability before it has deployment trust.
/// This verifier still checks the handshake signature with the certificate's key.
#[derive(Debug)]
struct ProbeVerifier(rustls::crypto::WebPkiSupportedAlgorithms);

impl ServerCertVerifier for ProbeVerifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Check that the carrier reaches a private TLS listener offering the hybrid group and leg-B ALPN.
/// This preflight sends no certificate and exposes no authenticated channel.
/// # Errors
/// Returns `InvalidData` if the peer cannot complete the server flight within the deadline.
pub async fn probe_over(carrier: Carrier, name: &str) -> io::Result<()> {
    let unexpected = || io::Error::from(io::ErrorKind::InvalidData);
    let provider = tls_hybrid::provider();
    let verifier = Arc::new(ProbeVerifier(provider.signature_verification_algorithms));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| unexpected())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![PROTOCOL.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    let stream = connect_tls(carrier, name, &Arc::new(config))
        .await
        .map_err(|_| unexpected())?;
    if stream.get_ref().1.alpn_protocol() != Some(PROTOCOL) {
        return Err(unexpected());
    }
    Ok(())
}

/// Dial the server-authenticated recovery ALPN without offering an expired client certificate.
/// # Errors
/// Refuses server name, root, ALPN, handshake, deadline or network failures.
pub async fn dial_recovery(
    address: SocketAddr,
    name: &str,
    config: &ClientConfig,
) -> io::Result<RecoveryConnection> {
    dial_recovery_over(Carrier::Tcp(dial_socket(address).await?), name, config).await
}

/// [`dial_recovery`] over an already open carrier, such as the web port's
/// `/remote/agent` WebSocket, for a device that has no direct listener to
/// dial (#1053). The checks are the same: server name, roots, ALPN and the
/// server's leaf.
/// # Errors
/// Refuses server name, root, ALPN, handshake, deadline or carrier failures.
pub async fn dial_recovery_over(
    carrier: Carrier,
    name: &str,
    config: &ClientConfig,
) -> io::Result<RecoveryConnection> {
    let stream = connect_tls(carrier, name, config).await?;
    if stream.get_ref().1.alpn_protocol() != Some(RECOVERY_PROTOCOL) {
        return Err(denied());
    }
    let server_leaf = peer_leaf(&stream)?;
    Ok(RecoveryConnection {
        channel: channel(stream),
        server_leaf: Some(server_leaf),
    })
}

/// A TCP connection, or why there is none. An unanswered one is a timeout, never a
/// refusal of this identity, which would start identity recovery (#580).
async fn connected<T>(connect: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    within(connect).await?
}

/// Keep connection construction separate so OS liveness can be verified on the
/// actual outgoing socket before the encrypted channel owns its split halves.
pub(crate) async fn dial_socket(address: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let socket = connected(tokio::net::TcpStream::connect(address)).await?;
    socket.set_nodelay(true)?;
    #[cfg(feature = "agent")]
    bound_silence(&socket);
    Ok(socket)
}

/// Ensures refused TCP keepalive / user-timeout options are logged at most once
/// per process (J1519 P3).
#[cfg(feature = "agent")]
static SILENCE_OPTION_LOGGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Record a refused `setsockopt` call at most once using `logged`, without
/// failing the caller's dial (J1519 P3).
#[cfg(feature = "agent")]
fn record_silence_option(
    option: &'static str,
    result: Result<(), nix::errno::Errno>,
    logged: &std::sync::atomic::AtomicBool,
    log: impl FnOnce(String),
) {
    if let Err(errno) = result
        && !logged.swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        log(format!(
            "Infraternal agent could not set {option} ({errno}); continuing dial without that TCP silence bound"
        ));
    }
}

/// Apply one TCP silence socket option, logging the first refusal once to
/// standard error and continuing the dial (J1519 P3).
#[cfg(feature = "agent")]
fn apply_silence_option(option: &'static str, result: Result<(), nix::errno::Errno>) {
    record_silence_option(option, result, &SILENCE_OPTION_LOGGED, |line| {
        infraternal_plugin_api::log_line!("{line}");
    });
}

/// Bound how long an outgoing TCP link may stay silent, for every link to the server.
///
/// Kernel keepalive probes end an idle one whose peer vanished, without a daemon
/// heartbeat or idle wakeups. On Linux a write may also stay unacknowledged for 60 s at
/// most. That ends a link whose own address went away, as after a network change: the
/// kernel then sends nothing and reports no error, and without a limit the link lasts
/// until its retry limit, about a quarter of an hour (#580).
///
/// If the kernel refuses any individual socket option (for example `TCP_USER_TIMEOUT`
/// or keepalive options in a restricted environment), the refusal is logged once to
/// standard error and the dial continues so connectivity is never blocked (J1519 P3).
#[cfg(feature = "agent")]
pub fn bound_silence(socket: &tokio::net::TcpStream) {
    use nix::sys::socket::{setsockopt, sockopt};
    apply_silence_option(
        "SO_KEEPALIVE",
        setsockopt(socket, sockopt::KeepAlive, &true),
    );
    #[cfg(target_os = "linux")]
    {
        apply_silence_option(
            "TCP_KEEPIDLE",
            setsockopt(socket, sockopt::TcpKeepIdle, &30),
        );
        // Keepalive alone only covers idle sockets: a queued write needs its own bound.
        apply_silence_option(
            "TCP_USER_TIMEOUT",
            setsockopt(socket, sockopt::TcpUserTimeout, &60_000),
        );
    }
    #[cfg(target_os = "macos")]
    apply_silence_option(
        "TCP_KEEPALIVE",
        setsockopt(socket, sockopt::TcpKeepAlive, &30),
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        apply_silence_option(
            "TCP_KEEPINTVL",
            setsockopt(socket, sockopt::TcpKeepInterval, &10),
        );
        apply_silence_option("TCP_KEEPCNT", setsockopt(socket, sockopt::TcpKeepCount, &3));
    }
}

/// Authenticate a server-side accepted socket before handing it to host admission.
/// # Errors
/// Refuses failed mutual verification or a handshake deadline.
pub async fn accept(
    socket: tokio::net::TcpStream,
    config: &ServerConfig,
) -> io::Result<Connection> {
    socket.set_nodelay(true)?;
    accept_over(Carrier::Tcp(socket), config).await
}

/// Run the server side of the mutual TLS handshake over an existing carrier,
/// with the same checks as [`accept`]. The HTTPS fallback uses it inside its
/// WebSocket (#559).
///
/// The production acceptor ([`recovery_server_config`]) does offer the
/// recovery ALPN, so a recovery peer can complete this handshake. It is still
/// refused here: `finish` requires the ordinary `infraternal/1` ALPN and never
/// hands the socket to the recovery exchange, which only the TCP/TLS listener
/// runs. The test `recovery_aware_acceptor_admits_only_a_valid_host_over_the_websocket`
/// pins this.
/// # Errors
/// Refuses failed mutual verification or a handshake deadline.
pub async fn accept_over(socket: Carrier, config: &ServerConfig) -> io::Result<Connection> {
    accept_over_explained(socket, config)
        .await
        .map(|(connection, _)| connection)
        .map_err(|(error, _)| error)
}

/// A client certificate as a server saw it, in the two forms an operator can search for.
///
/// Both come from an unauthenticated peer when the handshake was refused; they are only
/// hexadecimal digits, so they are safe to print.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PresentedCertificate {
    /// SHA-256 of the leaf's DER bytes, as the server's authority ledger stores it.
    pub fingerprint: [u8; 32],
    /// The leaf's serial number in hexadecimal.
    pub serial: String,
}

/// Why the server's side of the mutual TLS handshake refused a peer (#719).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// The peer sent no client certificate.
    NoCertificate,
    /// The certificate's validity has ended.
    Expired,
    /// The certificate's validity has not started.
    NotYetValid,
    /// No trusted authority of this server signed the certificate.
    UnknownAuthority,
    /// The certificate or protocol failed another check. The reason uses fixed local text.
    Rejected(&'static str),
    /// The handshake ended before a certificate could be judged.
    Incomplete,
}

/// What a server can say about a handshake it refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refusal {
    /// The leaf the peer presented, when it presented one.
    pub certificate: Option<PresentedCertificate>,
    /// The first check that failed.
    pub reason: RefusalReason,
}

/// The two printable names of a presented leaf.
fn presented(certificate: &openssl::x509::X509Ref) -> Option<PresentedCertificate> {
    Some(PresentedCertificate {
        fingerprint: certificate
            .digest(openssl::hash::MessageDigest::sha256())
            .ok()?
            .as_ref()
            .try_into()
            .ok()?,
        serial: certificate
            .serial_number()
            .to_bn()
            .ok()?
            .to_hex_str()
            .ok()?
            .to_string(),
    })
}

tokio::task_local! {
    /// A certificate refusal belongs to the one handshake that polled the verifier.
    static REFUSED_LEAF: RefCell<Option<Refusal>>;
}

/// Record failures for the explained WebSocket accept without changing `WebPKI`'s verdict.
#[derive(Debug)]
struct RecordRefusal(Arc<dyn ClientCertVerifier>);

/// Record fixed local diagnostics and public certificate identifiers.
fn record_refusal(leaf: &CertificateDer<'_>, error: &rustls::Error) {
    use rustls::CertificateError as Cert;
    let reason = match error {
        rustls::Error::InvalidCertificate(Cert::Expired | Cert::ExpiredContext { .. }) => {
            RefusalReason::Expired
        }
        rustls::Error::InvalidCertificate(Cert::NotValidYet | Cert::NotValidYetContext { .. }) => {
            RefusalReason::NotYetValid
        }
        rustls::Error::InvalidCertificate(Cert::UnknownIssuer | Cert::BadSignature) => {
            RefusalReason::UnknownAuthority
        }
        _ => RefusalReason::Rejected("client certificate verification failed"),
    };
    let _ = REFUSED_LEAF.try_with(|slot| {
        let certificate = X509::from_der(leaf.as_ref())
            .ok()
            .as_deref()
            .and_then(presented);
        slot.replace(Some(Refusal {
            certificate,
            reason,
        }));
    });
}

impl ClientCertVerifier for RecordRefusal {
    fn client_auth_mandatory(&self) -> bool {
        self.0.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let result = if intermediates.len() > 2 {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        } else {
            self.0.verify_client_cert(leaf, intermediates, now)
        };
        result.inspect_err(|error| record_refusal(leaf, error))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0
            .verify_tls13_signature(message, certificate, signature)
            .inspect_err(|error| record_refusal(certificate, error))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// Finish the server handshake before application bytes or a peer identity can escape.
async fn accept_tls(socket: Carrier, config: &ServerConfig) -> io::Result<Stream> {
    within(TlsAcceptor::from(config.clone()).accept(socket))
        .await?
        .map(Into::into)
}

/// The peer's verified leaf, parsed for the enrollment and revocation callers.
fn peer_leaf(stream: &Stream) -> io::Result<X509> {
    let leaf = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(denied)?;
    X509::from_der(leaf.as_ref()).map_err(|_| denied())
}

/// Describe a handshake that ended before `WebPKI` recorded a certificate verdict.
fn refused_handshake(error: &io::Error) -> Refusal {
    let reason = match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::NoCertificatesPresented) => RefusalReason::NoCertificate,
        Some(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)) => {
            RefusalReason::Rejected("the infraternal link requires X25519MLKEM768 key exchange")
        }
        _ => RefusalReason::Incomplete,
    };
    Refusal {
        certificate: None,
        reason,
    }
}

/// [`accept_over`], also saying which certificate the peer presented and why it was refused.
/// # Errors
/// As [`accept_over`], with the [`Refusal`] beside the error.
pub async fn accept_over_explained(
    socket: Carrier,
    config: &ServerConfig,
) -> Result<(Connection, PresentedCertificate), (io::Error, Refusal)> {
    admitted_explained(handshake_explained(socket, config).await?)
}

/// What [`accept_over_recovery_aware`] accepted on a carrier.
pub enum AcceptedOver {
    /// An ordinary mutual-TLS link, with the certificate the peer presented.
    Host(Connection, PresentedCertificate),
    /// The certificate-free recovery ALPN. Only the recovery exchange may read it.
    Recovery(RecoveryConnection),
}

/// [`accept_over_explained`] that also accepts the recovery ALPN, as
/// [`accept_recovery_aware`] does on the TCP listener, so a device with no
/// direct listener can recover an expired certificate through the web port
/// (#1053). A recovery peer must send no certificate; a recovery peer with one
/// is refused like any peer without the ordinary ALPN.
/// # Errors
/// As [`accept_over_explained`], with the [`Refusal`] beside the error.
pub async fn accept_over_recovery_aware(
    socket: Carrier,
    config: &ServerConfig,
) -> Result<AcceptedOver, (io::Error, Refusal)> {
    let stream = handshake_explained(socket, config).await?;
    let session = stream.get_ref().1;
    if session.alpn_protocol() == Some(RECOVERY_PROTOCOL) && session.peer_certificates().is_none() {
        return Ok(AcceptedOver::Recovery(RecoveryConnection {
            channel: channel(stream),
            server_leaf: None,
        }));
    }
    admitted_explained(stream)
        .map(|(connection, certificate)| AcceptedOver::Host(connection, certificate))
}

/// Run the server handshake over `socket` and, when it fails, say which
/// certificate the peer presented and why it was refused.
async fn handshake_explained(
    socket: Carrier,
    config: &ServerConfig,
) -> Result<Stream, (io::Error, Refusal)> {
    let (handshake, refusal) = REFUSED_LEAF
        .scope(RefCell::new(None), async {
            let handshake = accept_tls(socket, config).await;
            (handshake, REFUSED_LEAF.with(RefCell::take))
        })
        .await;
    handshake.map_err(|error| {
        let refusal = refusal.unwrap_or_else(|| refused_handshake(&error));
        (handshake_failure(error), refusal)
    })
}

/// Require the ordinary ALPN and a client certificate on a finished
/// handshake, keeping the certificate for the refusal log.
fn admitted_explained(
    stream: Stream,
) -> Result<(Connection, PresentedCertificate), (io::Error, Refusal)> {
    let certificate = peer_leaf(&stream)
        .ok()
        .as_deref()
        .and_then(presented)
        .ok_or_else(|| {
            (
                denied(),
                Refusal {
                    certificate: None,
                    reason: RefusalReason::NoCertificate,
                },
            )
        })?;
    let connection = finish(stream, false).map_err(|error| {
        (
            error,
            Refusal {
                certificate: Some(certificate.clone()),
                reason: RefusalReason::Rejected("the peer did not select the agent protocol"),
            },
        )
    })?;
    Ok((connection, certificate))
}

/// Accept ordinary mutual TLS or the separate certificate-free recovery ALPN.
/// # Errors
/// Refuses an invalid TLS handshake, ALPN or certificate state.
pub async fn accept_recovery_aware(
    socket: tokio::net::TcpStream,
    config: &ServerConfig,
) -> io::Result<AcceptedConnection> {
    socket.set_nodelay(true)?;
    let stream = accept_tls(Carrier::Tcp(socket), config)
        .await
        .map_err(handshake_failure)?;
    match stream.get_ref().1.alpn_protocol() {
        Some(PROTOCOL) => finish(stream, false).map(AcceptedConnection::Host),
        Some(RECOVERY_PROTOCOL) if stream.get_ref().1.peer_certificates().is_none() => {
            Ok(AcceptedConnection::Recovery(RecoveryConnection {
                channel: channel(stream),
                server_leaf: None,
            }))
        }
        _ => Err(denied()),
    }
}

/// Require ordinary ALPN and the authenticated leaf before exposing a channel.
fn finish(stream: Stream, dialed: bool) -> io::Result<Connection> {
    if stream.get_ref().1.alpn_protocol() != Some(PROTOCOL) {
        return Err(denied());
    }
    let peer = peer_leaf(&stream)?;
    let peer_fingerprint = peer
        .digest(openssl::hash::MessageDigest::sha256())
        .map_err(|_| denied())?
        .as_ref()
        .try_into()
        .map_err(|_| denied())?;
    Ok(Connection {
        channel: channel(stream),
        peer_fingerprint,
        peer_leaf: dialed.then_some(peer),
    })
}

/// Wrap an accepted TLS stream as a channel that can be retired.
pub(crate) fn channel(stream: Stream) -> TcpTls {
    let (reader, writer) = tokio::io::split(stream);
    TcpTls {
        retired: tokio::sync::watch::channel(false).0,
        reader: tokio::sync::Mutex::new(reader),
        writer: tokio::sync::Mutex::new(writer),
    }
}

/// Disposable certificates for transport tests, and the transport's own tests, including
/// how a failed dial is reported.
#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    #[cfg(test)]
    use super::*;
    #[cfg(not(test))]
    use super::{Identity, PKey, X509};
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        x509::{
            X509NameBuilder,
            extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
        },
    };
    #[cfg(test)]
    use tokio::net::TcpListener;

    /// Construct a disposable certificate fixture for real transport tests.
    /// # Panics
    /// Panics if the test certificate or its key cannot be constructed.
    #[must_use]
    pub fn root() -> Identity {
        let key = PKey::generate_ed25519().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test CA").unwrap();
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
        cert.set_not_after(&Asn1Time::days_from_now(8).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::null()).unwrap();
        Identity {
            certificate: cert.build(),
            key,
        }
    }
    /// Construct a disposable certificate fixture for real transport tests.
    /// # Panics
    /// Panics if the test certificate or its key cannot be constructed.
    #[must_use]
    pub fn leaf(ca: &Identity, server: bool) -> Identity {
        let key = PKey::generate_ed25519().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test leaf").unwrap();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(
            &BigNum::from_u32(if server { 2 } else { 3 })
                .unwrap()
                .to_asn1_integer()
                .unwrap(),
        )
        .unwrap();
        cert.set_subject_name(&name.build()).unwrap();
        cert.set_issuer_name(ca.certificate.subject_name()).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(7).unwrap())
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
        let mut eku = ExtendedKeyUsage::new();
        if server {
            eku.server_auth();
        } else {
            eku.client_auth();
        }
        cert.append_extension(eku.build().unwrap()).unwrap();
        cert.append_extension(
            SubjectAlternativeName::new()
                .dns("localhost")
                .build(&cert.x509v3_context(Some(&ca.certificate), None))
                .unwrap(),
        )
        .unwrap();
        cert.sign(&ca.key, MessageDigest::null()).unwrap();
        Identity {
            certificate: cert.build(),
            key,
        }
    }
    /// Serve a trusted leaf with the requested ALPN and one classical group.
    #[cfg(test)]
    fn classical_server(server: &Identity, protocol: &'static [u8]) -> openssl::ssl::Ssl {
        use openssl::ssl::{AlpnError, Ssl, SslAcceptor, SslMethod, SslVersion, select_next_proto};
        let mut peer = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        peer.set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        peer.set_groups_list("X25519").unwrap();
        peer.set_certificate(&server.certificate).unwrap();
        peer.set_private_key(&server.key).unwrap();
        peer.set_alpn_select_callback(move |_, offered| {
            select_next_proto(protocol, offered).ok_or(AlpnError::ALERT_FATAL)
        });
        Ssl::new(peer.build().context()).unwrap()
    }

    /// A generic TLS alert can have several causes and carries no group verdict.
    #[test]
    fn generic_handshake_alert_does_not_claim_a_group_mismatch() {
        let alert = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
        let error = handshake_failure(io::Error::new(io::ErrorKind::InvalidData, alert));
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), denied().to_string());
    }

    /// The private tunnel dial refuses a trusted server that offers only X25519.
    #[tokio::test]
    async fn private_tls_refuses_classical_only_server() {
        let ca = root();
        let server = leaf(&ca, true);
        let client = leaf(&ca, false);
        let (near, far) = tokio::io::duplex(16 * 1024);
        let ssl = classical_server(&server, b"\x0dinfraternal/1");
        let mut peer = tokio_openssl::SslStream::new(ssl, far).unwrap();
        let client = client_config(&client, &[ca.certificate]).unwrap();
        let (result, _) = tokio::join!(
            dial_over(Carrier::Tunnel(Box::new(near)), "localhost", &client),
            Pin::new(&mut peer).accept(),
        );
        assert!(
            result.is_err(),
            "private TLS accepted a classical-only peer"
        );
    }

    /// Recovery uses the same mandatory hybrid even though it omits client identity.
    #[tokio::test]
    async fn recovery_tls_refuses_classical_only_server() {
        let ca = root();
        let server = leaf(&ca, true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let ssl = classical_server(&server, b"\x1dinfraternal/remote-recovery/1");
        let client = recovery_client_config(&[ca.certificate]).unwrap();
        let (dial, accept) = tokio::join!(dial_recovery(address, "localhost", &client), async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut peer = tokio_openssl::SslStream::new(ssl, socket).unwrap();
            Pin::new(&mut peer).accept().await
        });
        assert!(
            dial.is_err() && accept.is_err(),
            "recovery accepted a classical-only peer"
        );
    }

    /// Offer only X25519 with valid trust and the identity state required by the ALPN.
    #[cfg(test)]
    fn classical_client(ca: &Identity, identity: Option<&Identity>, alpn: &[u8]) -> ClientConfig {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519);
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots_der(std::slice::from_ref(&ca.certificate)).unwrap());
        let mut config = match identity {
            Some(identity) => {
                builder.with_client_cert_resolver(certified_identity(identity).unwrap())
            }
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![alpn.to_vec()];
        Arc::new(config)
    }

    /// Private TCP rejects an otherwise trusted client at key exchange.
    #[tokio::test]
    async fn private_tls_refuses_classical_only_client() {
        let ca = root();
        let identity = leaf(&ca, false);
        let client = classical_client(&ca, Some(&identity), PROTOCOL);
        let server = server_config(&leaf(&ca, true), &[ca.certificate]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (dial, accepted) = tokio::join!(dial(address, "localhost", &client), async {
            let (socket, _) = listener.accept().await.unwrap();
            accept(socket, &server).await
        });
        assert!(dial.is_err());
        assert_eq!(
            accepted
                .err()
                .expect("classical client was accepted")
                .to_string(),
            tls_hybrid::required().to_string()
        );
    }

    /// Recovery rejects a classical-only client even when it may omit its certificate.
    #[tokio::test]
    async fn recovery_tls_refuses_classical_only_client() {
        let ca = root();
        let client = classical_client(&ca, None, RECOVERY_PROTOCOL);
        let server = recovery_server_config(&leaf(&ca, true), &[ca.certificate]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (dial, accepted) = tokio::join!(dial_recovery(address, "localhost", &client), async {
            let (socket, _) = listener.accept().await.unwrap();
            accept_recovery_aware(socket, &server).await
        });
        assert!(dial.is_err());
        assert_eq!(
            accepted
                .err()
                .expect("classical client was accepted")
                .to_string(),
            tls_hybrid::required().to_string()
        );
    }

    /// No application traffic is required for the kernel to retire a vanished
    /// server. Exercise the real socket, rather than transport configuration data.
    #[cfg(all(feature = "agent", target_os = "linux"))]
    #[tokio::test]
    async fn outgoing_tcp_detects_a_vanished_peer_without_application_traffic() {
        use nix::sys::socket::{getsockopt, sockopt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = dial_socket(listener.local_addr().unwrap()).await.unwrap();
        let _peer = listener.accept().await.unwrap();
        assert!(getsockopt(&socket, sockopt::KeepAlive).unwrap());
        assert_eq!(getsockopt(&socket, sockopt::TcpKeepIdle).unwrap(), 30);
        assert_eq!(getsockopt(&socket, sockopt::TcpKeepInterval).unwrap(), 10);
        assert_eq!(getsockopt(&socket, sockopt::TcpKeepCount).unwrap(), 3);
        assert_eq!(
            getsockopt(&socket, sockopt::TcpUserTimeout).unwrap(),
            60_000
        );
    }

    /// #719: a refused peer is described by its certificate and the failed check, and the
    /// description never changes who is admitted.
    #[tokio::test]
    async fn a_refused_peer_is_described_by_its_certificate_and_reason() {
        let ca = root();
        let other = root();
        let acceptor =
            server_config(&leaf(&ca, true), std::slice::from_ref(&ca.certificate)).unwrap();
        let admitted = leaf(&ca, false);
        let stranger = leaf(&other, false);
        let mut expired = leaf(&ca, false);
        expired.certificate = {
            let mut builder = X509::builder().unwrap();
            builder.set_version(2).unwrap();
            builder
                .set_serial_number(&BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            builder
                .set_subject_name(expired.certificate.subject_name())
                .unwrap();
            builder
                .set_issuer_name(ca.certificate.subject_name())
                .unwrap();
            builder.set_pubkey(&expired.key).unwrap();
            builder
                .set_not_before(&Asn1Time::from_unix(1_000_000).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::from_unix(2_000_000).unwrap())
                .unwrap();
            let mut usage = ExtendedKeyUsage::new();
            usage.client_auth();
            builder.append_extension(usage.build().unwrap()).unwrap();
            builder.sign(&ca.key, MessageDigest::null()).unwrap();
            builder.build()
        };
        for (identity, reason, serial) in [
            (&admitted, None, "03"),
            (&stranger, Some(RefusalReason::UnknownAuthority), "03"),
            (&expired, Some(RefusalReason::Expired), "07"),
        ] {
            let (near, far) = tokio::io::duplex(16 * 1024);
            // The client trusts the server's authority whatever signed its own leaf.
            let client = client_config(identity, std::slice::from_ref(&ca.certificate)).unwrap();
            let (accepted, _dialed) = tokio::join!(
                accept_over_explained(Carrier::Tunnel(Box::new(near)), &acceptor),
                dial_over(Carrier::Tunnel(Box::new(far)), "localhost", &client),
            );
            let fingerprint: [u8; 32] = identity
                .certificate
                .digest(MessageDigest::sha256())
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let expected = PresentedCertificate {
                fingerprint,
                serial: serial.to_owned(),
            };
            match (accepted, reason) {
                (Ok((connection, certificate)), None) => {
                    assert_eq!(connection.peer_fingerprint, fingerprint);
                    assert_eq!(certificate, expected);
                }
                (Err((error, refusal)), Some(reason)) => {
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(
                        refusal,
                        Refusal {
                            certificate: Some(expected),
                            reason,
                        }
                    );
                }
                (accepted, reason) => panic!("expected {reason:?}, accepted: {}", accepted.is_ok()),
            }
        }
    }

    /// J1495-7: a TCP dial that nobody answers ends as a timeout, never as a refusal of
    /// this identity, which would start identity recovery. Linux only: a full listener
    /// queue stays silent there.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unanswered_address_is_a_timeout_not_a_refusal() {
        // A listener that takes no connection, its queue full: further ones get no answer.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let address = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        loop {
            let wait = std::time::Duration::from_millis(200);
            match tokio::time::timeout(wait, tokio::net::TcpStream::connect(address)).await {
                Ok(connected) => queued.push(connected.unwrap()),
                Err(_) => break,
            }
            assert!(queued.len() < 16, "the listener's queue never filled");
        }
        tokio::time::pause();
        let failed = dial_socket(address).await.unwrap_err();
        assert_eq!(failed.kind(), io::ErrorKind::TimedOut);
    }

    /// A server that does not answer is a timeout, not a refusal: only a refusal may
    /// start identity recovery (#580).
    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_runs_out_of_time_is_reported_as_a_timeout() {
        let ca = root();
        let config =
            client_config(&leaf(&ca, false), std::slice::from_ref(&ca.certificate)).unwrap();
        let (near, _silent) = tokio::io::duplex(65_536);
        let error = dial_over(Carrier::Tunnel(Box::new(near)), "localhost", &config)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    /// A connection that ends during the handshake is a broken connection, not a
    /// refusal: a server that refuses says so.
    #[tokio::test]
    async fn a_handshake_cut_off_by_the_network_is_not_a_refusal() {
        use tokio::io::AsyncReadExt as _;
        let ca = root();
        let config =
            client_config(&leaf(&ca, false), std::slice::from_ref(&ca.certificate)).unwrap();
        let (near, mut far) = tokio::io::duplex(65_536);
        let cut = tokio::spawn(async move {
            // Take the first flight, answer nothing and close.
            let mut flight = [0; 64];
            far.read_exact(&mut flight).await.unwrap();
        });
        let error = dial_over(Carrier::Tunnel(Box::new(near)), "localhost", &config)
            .await
            .err()
            .unwrap();
        assert_ne!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        cut.await.unwrap();
    }

    /// A TCP connection nobody answers is a timeout; a refused one stays refused.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_tcp_connect_is_a_timeout() {
        let silent = connected(std::future::pending::<io::Result<()>>()).await;
        assert_eq!(silent.err().unwrap().kind(), io::ErrorKind::TimedOut);
        let refused = connected(std::future::ready(Err::<(), _>(
            io::ErrorKind::ConnectionRefused.into(),
        )))
        .await;
        assert_eq!(
            refused.err().unwrap().kind(),
            io::ErrorKind::ConnectionRefused
        );
    }

    /// A recovery dial the network cuts off is not reported as a refusal either.
    #[tokio::test]
    async fn a_cut_recovery_dial_is_not_a_refusal() {
        use tokio::io::AsyncReadExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let cut = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Take the first flight, answer nothing and close.
            let mut hello = [0; 4_096];
            let _ = socket.read(&mut hello).await;
        });
        let config = recovery_client_config(&[root().certificate]).unwrap();
        let error = dial_recovery(address, "localhost", &config)
            .await
            .err()
            .unwrap();
        assert_ne!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        cut.await.unwrap();
    }

    /// Bytes that are no TLS answer are still a refusal.
    #[tokio::test]
    async fn an_answer_that_is_not_tls_is_refused() {
        use tokio::io::AsyncWriteExt as _;
        let ca = root();
        let config =
            client_config(&leaf(&ca, false), std::slice::from_ref(&ca.certificate)).unwrap();
        let (near, mut far) = tokio::io::duplex(65_536);
        far.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await
            .unwrap();
        let error = dial_over(Carrier::Tunnel(Box::new(near)), "localhost", &config)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn mutual_tls_delivers_exact_bytes_and_verified_leaf_fingerprints() {
        let ca = root();
        let server = leaf(&ca, true);
        let client = leaf(&ca, false);
        let server_fingerprint: [u8; 32] = server
            .certificate
            .digest(MessageDigest::sha256())
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let client_fingerprint: [u8; 32] = client
            .certificate
            .digest(MessageDigest::sha256())
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let server = server_config(&server, std::slice::from_ref(&ca.certificate)).unwrap();
        let client = client_config(&client, &[ca.certificate]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let peer = accept(listener.accept().await.unwrap().0, &server)
                .await
                .unwrap();
            assert_eq!(peer.peer_fingerprint, client_fingerprint);
            let mut received = Vec::new();
            let mut buffer = [0; 16];
            while received.len() < 9 {
                let n = peer.channel.read(&mut buffer).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&buffer[..n]);
            }
            assert_eq!(received, b"unchanged");
            peer.channel.write(b"framing").await.unwrap();
        });
        let peer = dial(address, "localhost", &client).await.unwrap();
        assert_eq!(peer.peer_fingerprint, server_fingerprint);
        peer.channel.write(b"unchanged").await.unwrap();
        let mut bytes = [0; 7];
        let mut n = 0;
        while n < bytes.len() {
            let read = peer.channel.read(&mut bytes[n..]).await.unwrap();
            assert!(read > 0);
            n += read;
        }
        assert_eq!(&bytes, b"framing");
        server.await.unwrap();
    }
    // Real TLS/TCP backpressure, not a synthetic future: authenticated peer
    // keeps the connection alive but deliberately supplies no application reads.
    #[tokio::test]
    async fn stalled_write_retires_both_directions_without_idle_polling() {
        let ca = root();
        let server =
            server_config(&leaf(&ca, true), std::slice::from_ref(&ca.certificate)).unwrap();
        let client = client_config(&leaf(&ca, false), &[ca.certificate]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            accept(listener.accept().await.unwrap().0, &server)
                .await
                .unwrap()
        });
        let peer = dial(address, "localhost", &client).await.unwrap();
        let server_peer = task.await.unwrap();
        let bytes = vec![0; 16 * 1024 * 1024];
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(7),
            peer.channel.write(&bytes),
        )
        .await
        .expect("stalled TLS write must have a progress deadline");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let mut byte = [0];
        assert!(peer.channel.read(&mut byte).await.is_err());
        assert!(
            peer.channel
                .write(b"cannot continue a partial frame")
                .await
                .is_err()
        );
        drop(server_peer);
    }

    #[tokio::test]
    async fn cancelled_partial_write_cannot_reuse_the_channel() {
        let ca = root();
        let server =
            server_config(&leaf(&ca, true), std::slice::from_ref(&ca.certificate)).unwrap();
        let client = client_config(&leaf(&ca, false), &[ca.certificate]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            accept(listener.accept().await.unwrap().0, &server)
                .await
                .unwrap()
        });
        let peer = dial(address, "localhost", &client).await.unwrap();
        let server_peer = task.await.unwrap();
        let bytes = vec![0; 16 * 1024 * 1024];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                peer.channel.write(&bytes)
            )
            .await
            .is_err()
        );
        let mut byte = [0];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                peer.channel.read(&mut byte)
            )
            .await
            .expect("cancelled writes must retire the reader too")
            .is_err()
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                peer.channel
                    .write(b"cancelled frame suffix must not be replaced")
            )
            .await
            .expect("cancelled writes must immediately retire TLS")
            .is_err()
        );
        drop(server_peer);
    }

    #[tokio::test]
    async fn untrusted_server_or_wrong_server_name_is_refused_before_bytes() {
        for wrong_name in [false, true] {
            let ca = root();
            let other = root();
            let server = leaf(&ca, true);
            let client = leaf(&ca, false);
            let server = server_config(&server, std::slice::from_ref(&ca.certificate)).unwrap();
            let client = client_config(
                &client,
                &[if wrong_name {
                    ca.certificate
                } else {
                    other.certificate
                }],
            )
            .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task =
                tokio::spawn(
                    async move { accept(listener.accept().await.unwrap().0, &server).await },
                );
            assert!(
                dial(
                    address,
                    if wrong_name {
                        "wrong.example"
                    } else {
                        "localhost"
                    },
                    &client
                )
                .await
                .is_err()
            );
            assert!(task.await.unwrap().is_err());
        }
    }
    #[tokio::test]
    async fn untrusted_client_never_reaches_server_admission() {
        let ca = root();
        let other = root();
        let server = leaf(&ca, true);
        let client = leaf(&other, false);
        let server = server_config(&server, std::slice::from_ref(&ca.certificate)).unwrap();
        let client = client_config(&client, &[ca.certificate]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task =
            tokio::spawn(async move { accept(listener.accept().await.unwrap().0, &server).await });
        let connection = dial(address, "localhost", &client).await;
        // TLS1.3 clients can finish before receiving a server's client-auth alert.
        // The server must refuse, regardless of when that alert reaches the dialer.
        assert!(task.await.unwrap().is_err());
        drop(connection);
    }

    /// J1519 P3: a refused `TCP_USER_TIMEOUT` or keepalive `setsockopt` logs
    /// once and never fails the dial.
    #[cfg(feature = "agent")]
    #[test]
    fn refused_silence_option_logs_once_and_does_not_fail_dial() {
        let logged = std::sync::atomic::AtomicBool::new(false);
        let mut lines = Vec::new();
        record_silence_option("SO_KEEPALIVE", Ok(()), &logged, |line| lines.push(line));
        assert_eq!(lines, Vec::<String>::new());

        record_silence_option(
            "TCP_USER_TIMEOUT",
            Err(nix::errno::Errno::ENOPROTOOPT),
            &logged,
            |line| lines.push(line),
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("TCP_USER_TIMEOUT"));

        // Subsequent refusals do not spam stderr.
        record_silence_option(
            "TCP_KEEPIDLE",
            Err(nix::errno::Errno::EPERM),
            &logged,
            |line| lines.push(line),
        );
        assert_eq!(lines.len(), 1);
    }
}
