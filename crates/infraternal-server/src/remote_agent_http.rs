//! Admits host and device links through the app listener's WebSocket.
//!
//! `/remote/agent` upgrades to a WebSocket and then runs the server side of
//! the leg-B mutual TLS session inside it, with the acceptor the QUIC and
//! TCP/TLS listeners use right now (our CA, the current rotating leaf, ALPN
//! `infraternal/1`, client certificate required). Whatever terminated the
//! outer HTTPS session, this process or a reverse proxy, only ever carried
//! leg-B ciphertext. The host's verified certificate then passes the same
//! durable ledger admission as a TCP/TLS link, and the link runs as one.
//!
//! When the listeners run the expired-certificate recovery service, a peer
//! that offers the certificate-free recovery ALPN on `/remote/agent` reaches
//! that same service, with its proof, rate limits and frame caps, exactly as on
//! the TCP/TLS listener, so a device without a direct listener can recover
//! (D237 Q17e, #1053). Recovery never reaches host admission. An enrolled
//! device uses `/remote/device` and its separate authority ledger and link
//! registry (#580); that route never serves recovery.

use crate::{
    enrollment::EnrollmentStore,
    remote_guard::AuthorityGuard,
    remote_link_refusals::{LinkRefusals, Refused},
    remote_runtime::RemoteHosts,
};
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hyper_util::rt::TokioIo;
use infraternal_agent::{
    remote_tls::{self, PresentedCertificate},
    remote_websocket::{NOT_READY_HEADER, NOT_READY_VALUE, WebSocketCarrier, carrier_config},
};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{handshake::derive_accept_key, protocol::Role},
};

const HANDSHAKE: Duration = Duration::from_secs(5);
/// Bytes an unauthenticated peer may make the server read before its TLS
/// client certificate is verified and admitted: the inner TLS client
/// flights (a `ClientHello`, including a post-quantum key share, then the
/// host certificate, its signature and Finished, together about 4 KiB),
/// possibly the first protocol frame sent with them, and the WebSocket
/// headers around each, with room to spare (#572 finding 6).
pub(crate) const PROOF_READ_BUDGET: usize = 16 * 1024;
/// Recovery exchanges the web port runs at once, across all sources. Each may
/// last up to 20 s, so they get their own pool instead of the 64 link
/// handshake slots (#1053). Each slot holds one TLS session and at most one
/// WebSocket message, a few MiB for the whole pool; 32 means a party must
/// hold 32 separate source networks to fill it.
pub(crate) const RECOVERY_SLOTS: usize = 32;
/// Recovery exchanges one source network may run at once: an IPv4 address or
/// an IPv6 /48 (`runtime::recovery_network`). A real exchange takes well under
/// a second, so devices behind one address take turns.
const RECOVERY_SOURCE_SLOTS: usize = 1;
/// How long a recovery peer on the web port may stay silent after its
/// handshake. A real infraternal agent sends its first request at once, so a
/// peer that holds a slot without a word loses it after this, and holding it
/// again costs a fresh handshake and one more of its source's recovery budget.
pub(crate) const RECOVERY_FIRST_FRAME: Duration = Duration::from_secs(2);
/// Bytes a recovery peer may make the server read on top of what is left of
/// [`PROOF_READ_BUDGET`]: two recovery frames of at most 32 KiB each, with the
/// TLS records and WebSocket headers around them, and room to spare. The peer
/// never proved a host key, so its pings and empty messages stay counted.
pub(crate) const RECOVERY_READ_BUDGET: usize = 72 * 1024;
/// Seconds between two lines about closed recovery peers.
const RECOVERY_REFUSAL_WINDOW: u64 = 60;

/// Caps how many bytes an unauthenticated `/remote/agent` socket may read
/// until its host is admitted (#572 finding 6).
///
/// It sits below the WebSocket layer, so it counts raw bytes, including
/// fragmented and control frames: without it, each of the 64 handshake slots
/// could be made to buffer a full WebSocket message for the 5 s handshake
/// deadline before TLS rejected anything. A read past the budget fails with
/// `InvalidData`, which ends the handshake. [`BudgetLift::lift`] removes the
/// cap once the host is admitted, and [`BudgetLift::raise`] adds a bounded
/// amount for a peer that may send more but never proved a key; the handle is
/// shared because by then the socket is owned by the TLS channel.
pub(crate) struct ProofBudget<S> {
    /// The upgraded connection.
    inner: S,
    /// Bytes still allowed while `lifted` is false.
    remaining: usize,
    /// Set by the [`BudgetLift`] handle once the host is admitted.
    lifted: Arc<AtomicBool>,
    /// Bytes the [`BudgetLift`] handle added that `remaining` has not taken yet.
    raised: Arc<AtomicUsize>,
}

/// Lifts or raises a [`ProofBudget`] from outside the socket.
pub(crate) struct BudgetLift {
    /// Shared with the budget's `lifted`.
    lifted: Arc<AtomicBool>,
    /// Shared with the budget's `raised`.
    raised: Arc<AtomicUsize>,
}

impl BudgetLift {
    /// Let the socket read without limit from now on: the peer has proved it
    /// holds an enrolled key.
    pub(crate) fn lift(&self) {
        self.lifted.store(true, Ordering::Release);
    }

    /// Let the socket read `bytes` more before the cap applies again, for a
    /// peer with bounded work left that never proved a key (a certificate
    /// recovery, #1053).
    pub(crate) fn raise(&self, bytes: usize) {
        self.raised.fetch_add(bytes, Ordering::AcqRel);
    }
}

impl<S> ProofBudget<S> {
    /// Wrap `inner` so at most `budget` bytes can be read until the returned
    /// handle lifts the cap.
    pub(crate) fn new(inner: S, budget: usize) -> (Self, BudgetLift) {
        let lifted = Arc::new(AtomicBool::new(false));
        let raised = Arc::new(AtomicUsize::new(0));
        (
            Self {
                inner,
                remaining: budget,
                lifted: lifted.clone(),
                raised: raised.clone(),
            },
            BudgetLift { lifted, raised },
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ProofBudget<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.lifted.load(Ordering::Acquire) {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // One swap per read, and only while the peer is unproved.
        this.remaining = this
            .remaining
            .saturating_add(this.raised.swap(0, Ordering::AcqRel));
        if this.remaining == 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        // Read into a window no larger than the budget. Zeroing it costs at
        // most the budget once per read, and only before admission.
        let window = buf.initialize_unfilled_to(this.remaining.min(buf.remaining()));
        let mut limited = ReadBuf::new(window);
        let result = Pin::new(&mut this.inner).poll_read(cx, &mut limited);
        let read = limited.filled().len();
        if let Poll::Ready(Ok(())) = result {
            buf.advance(read);
            this.remaining -= read;
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProofBudget<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// What the two agent-link routes share: the host registry, the enrollment ledger, the
/// limits on unproved peers and the refusal log.
#[derive(Clone)]
struct Api {
    hosts: RemoteHosts,
    store: EnrollmentStore,
    admission: Arc<Semaphore>,
    sources: Arc<crate::remote_admission::SourceSlots>,
    /// Recovery exchanges in flight, apart from the link handshake slots.
    recovery: Arc<Semaphore>,
    /// Recovery exchanges in flight per source network.
    recovery_sources: Arc<crate::remote_admission::SourceSlots>,
    /// How long a recovery peer may stay silent after its handshake.
    recovery_first_frame: Duration,
    /// Unix second of the last line about a closed recovery peer.
    recovery_refused: Arc<AtomicU64>,
    /// One described line a minute for each refused peer (#719).
    refusals: Arc<LinkRefusals>,
}

impl Api {
    /// The routes' state with the given link handshake limits and refusal
    /// log, and the fixed recovery pool ([`RECOVERY_SLOTS`] in all,
    /// [`RECOVERY_SOURCE_SLOTS`] per source network, [`RECOVERY_FIRST_FRAME`]
    /// to the first request).
    fn new(
        hosts: RemoteHosts,
        store: EnrollmentStore,
        admission: Arc<Semaphore>,
        sources: Arc<crate::remote_admission::SourceSlots>,
        refusals: Arc<LinkRefusals>,
    ) -> Self {
        Self {
            hosts,
            store,
            admission,
            sources,
            recovery: Arc::new(Semaphore::new(RECOVERY_SLOTS)),
            recovery_sources: Arc::new(crate::remote_admission::SourceSlots::keyed(
                RECOVERY_SOURCE_SLOTS,
                crate::runtime::recovery_network,
            )),
            recovery_first_frame: RECOVERY_FIRST_FRAME,
            recovery_refused: Arc::default(),
            refusals,
        }
    }

    /// The same state with a recovery pool of `slots` in all and `per_source`
    /// per source network, whose peers get `first_frame` to their first
    /// request, so a test can fill the pool without many source networks.
    #[cfg(test)]
    #[must_use]
    fn with_recovery(mut self, slots: usize, per_source: usize, first_frame: Duration) -> Self {
        self.recovery = Arc::new(Semaphore::new(slots));
        self.recovery_sources = Arc::new(crate::remote_admission::SourceSlots::keyed(
            per_source,
            crate::runtime::recovery_network,
        ));
        self.recovery_first_frame = first_frame;
        self
    }
}

/// Say that a recovery peer was closed unserved, at most once every
/// [`RECOVERY_REFUSAL_WINDOW`], so an operator can see when the web port's
/// recovery pool or a source's recovery budget runs out (#1053). Fixed text
/// only: the peer proved nothing.
fn log_recovery_refusal(api: &Api, reason: &'static str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let last = api.recovery_refused.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= RECOVERY_REFUSAL_WINDOW
        && api
            .recovery_refused
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        eprintln!(
            "Infraternal agent HTTPS link closed a device's certificate recovery: {reason}. Further closes are not logged for a minute."
        );
    }
}

/// Write the described refusal, if this peer's window allows one (#719).
async fn log_refusal(
    api: &Api,
    address: IpAddr,
    certificate: Option<&PresentedCertificate>,
    refused: Refused,
    error: io::ErrorKind,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(i64::MAX);
    if let Some(line) = api
        .refusals
        .describe(&api.store, address, certificate, refused, error, now)
        .await
    {
        api.refusals.write(line);
    }
}

/// Record the refusing stage using only fixed text and the error kind. These
/// errors can come from unauthenticated clients and must never print credentials.
fn admission_phase<T>(phase: &'static str, result: io::Result<T>) -> io::Result<T> {
    #[cfg(test)]
    if result.is_ok() {
        eprintln!("Infraternal agent HTTPS link completed {phase}");
    }
    result.inspect_err(|error| {
        eprintln!(
            "Infraternal agent HTTPS link refused during {phase} ({:?})",
            error.kind()
        );
    })
}

/// Add the agent path only when D168 enrollment is configured for this runtime.
/// Admission limits cover unauthenticated handshake work; enrolled links use `RemoteHosts`.
pub(crate) fn router(hosts: RemoteHosts, store: EnrollmentStore) -> Router {
    Router::new()
        .route("/remote/agent", get(upgrade))
        .route("/remote/device", get(upgrade_device))
        .with_state(Api::new(
            hosts,
            store,
            Arc::new(Semaphore::new(64)),
            Arc::new(crate::remote_admission::SourceSlots::new(4)),
            Arc::default(),
        ))
}

/// The limits a test runs a `/remote/agent` route under, each small enough to
/// fill from one loopback address.
#[cfg(test)]
pub(crate) struct TestLimits {
    /// Link handshake slots in all.
    pub(crate) link: usize,
    /// Link handshake slots per source.
    pub(crate) link_per_source: usize,
    /// Recovery slots in all.
    pub(crate) recovery: usize,
    /// Recovery slots per source network.
    pub(crate) recovery_per_source: usize,
    /// How long a recovery peer may stay silent after its handshake.
    pub(crate) first_frame: Duration,
}

/// [`router`] under `limits`, writing refusals to `refusals`, so a test can
/// fill each pool and read what the route logged.
#[cfg(test)]
pub(crate) fn router_with_limits(
    hosts: RemoteHosts,
    store: EnrollmentStore,
    limits: &TestLimits,
    refusals: Arc<LinkRefusals>,
) -> Router {
    Router::new()
        .route("/remote/agent", get(upgrade))
        .route("/remote/device", get(upgrade_device))
        .with_state(
            Api::new(
                hosts,
                store,
                Arc::new(Semaphore::new(limits.link)),
                Arc::new(crate::remote_admission::SourceSlots::new(
                    limits.link_per_source,
                )),
                refusals,
            )
            .with_recovery(
                limits.recovery,
                limits.recovery_per_source,
                limits.first_frame,
            ),
        )
}

/// Accept the WebSocket upgrade by hand so the socket starts under a
/// [`ProofBudget`]. The infraternal agent connects over HTTP/1.1 only, so
/// this checks exactly the RFC 6455 opening handshake and answers 101.
fn upgrade(State(api): State<Api>, request: Request) -> std::future::Ready<Response> {
    std::future::ready(upgrade_carrier(api, request, AdmissionKind::Host))
}

/// Select the device-only ledger for this upgrade before accepting credentials.
fn upgrade_device(State(api): State<Api>, request: Request) -> std::future::Ready<Response> {
    std::future::ready(upgrade_carrier(api, request, AdmissionKind::Device))
}

/// Which ledger is allowed to authorize the authenticated carrier.
#[derive(Clone, Copy)]
enum AdmissionKind {
    /// A regular infraternal agent.
    Host,
    /// A mobile device that can serve mesh control only.
    Device,
}

/// Bound the unauthenticated upgrade work for either kind of dial.
fn upgrade_carrier(api: Api, mut request: Request, kind: AdmissionKind) -> Response {
    let address = client_address(&request);
    let Some(accept) = websocket_accept(request.headers()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(on_upgrade) = request
        .extensions_mut()
        .remove::<hyper::upgrade::OnUpgrade>()
    else {
        return StatusCode::UPGRADE_REQUIRED.into_response();
    };
    let Some(source) = api.sources.reserve(address) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Ok(permit) = api.admission.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let device = matches!(kind, AdmissionKind::Device);
    // Refuse before the upgrade when the server has no TLS acceptor (or device link registry):
    // the agent's preflight reads the marked 503 as unfinished device connections and waits.
    // This runs after the admission limits so unauthenticated floods hit 429 first without
    // per-request stderr noise; a poisoned listener lock is a 500 server error, never "not ready"
    // (#1073).
    match carrier_readiness(&api.hosts, device) {
        Ok(true) => {}
        Ok(false) => return not_ready_response(),
        Err(error) => {
            eprintln!("Infraternal HTTPS link failed: {error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    tokio::spawn(async move {
        // The permits move into this task, so a failed upgrade returns them.
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let (budgeted, lift) = ProofBudget::new(TokioIo::new(upgraded), PROOF_READ_BUDGET);
        let socket =
            WebSocketStream::from_raw_socket(budgeted, Role::Server, Some(carrier_config())).await;
        // The host path reports each admission phase itself; a device link's end is reported here.
        if let Err(error) = admit(socket, lift, api, address, source, permit, kind).await
            && device
        {
            eprintln!("Infraternal HTTPS link ended ({:?})", error.kind());
        }
    });
    upgrade_response(accept)
}

/// Check whether the server's listeners are ready to accept this upgrade: `Ok(true)` when ready,
/// `Ok(false)` when device connections have not been set up yet, and `Err` when the listener
/// lock is poisoned (#1073).
fn carrier_readiness(hosts: &RemoteHosts, device: bool) -> io::Result<bool> {
    if hosts.current_acceptor()?.is_none() {
        return Ok(false);
    }
    if device && hosts.device_links()?.is_none() {
        return Ok(false);
    }
    Ok(true)
}

/// Refuse an upgrade before accepting it while the server has no TLS acceptor or device links.
fn not_ready_response() -> Response {
    let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
    response.headers_mut().insert(
        header::HeaderName::from_static(NOT_READY_HEADER),
        HeaderValue::from_static(NOT_READY_VALUE),
    );
    response
}

/// Resolve the same trusted client address for all proof-carrying upgrade routes.
pub(crate) fn client_address(request: &Request) -> IpAddr {
    request
        .extensions()
        .get::<crate::runtime::ClientAddress>()
        .map(|address| address.0)
        .or_else(|| {
            request
                .extensions()
                .get::<ConnectInfo<std::net::SocketAddr>>()
                .map(|address| address.0.ip())
        })
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

/// Return the HTTP/1.1 switch response for an accepted WebSocket opening request.
pub(crate) fn upgrade_response(accept: HeaderValue) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    response
}

/// Check an HTTP/1.1 WebSocket opening request and return the
/// `Sec-WebSocket-Accept` value for it, or `None` when it is not one.
pub(crate) fn websocket_accept(headers: &HeaderMap) -> Option<HeaderValue> {
    let has_token = |name: header::HeaderName, token: &str| {
        headers.get_all(name).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case(token))
            })
        })
    };
    let version = headers.get(header::SEC_WEBSOCKET_VERSION)?;
    if !has_token(header::CONNECTION, "upgrade")
        || !has_token(header::UPGRADE, "websocket")
        || version.as_bytes() != b"13"
    {
        return None;
    }
    let key = headers.get(header::SEC_WEBSOCKET_KEY)?;
    HeaderValue::from_str(&derive_accept_key(key.as_bytes())).ok()
}

/// Refuse HTTPS admission before the handshake if the server has no current TLS acceptor.
fn require_acceptor<T>(acceptor: io::Result<Option<T>>) -> io::Result<T> {
    admission_phase(
        "server TLS setup",
        acceptor.and_then(|acceptor| acceptor.ok_or_else(|| io::ErrorKind::NotConnected.into())),
    )
}

/// Bound the ledger lookup. Only a completed ledger refusal can indicate retirement; the
/// caller describes such a refusal, so only the deadline is reported here.
async fn ledger_lookup<T>(
    lookup: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<io::Result<T>> {
    const PHASE: &str = "enrolled certificate lookup";
    match tokio::time::timeout(HANDSHAKE, lookup).await {
        Ok(result) => Ok(result),
        Err(_) => admission_phase(PHASE, Err(io::ErrorKind::TimedOut.into())),
    }
}

/// Run leg-B TLS inside the upgraded socket, admit the verified host
/// certificate and its protocol Hello, then hand the link to the host
/// registry. Handshake capacity returns once the Hello is validated; the
/// bounded per-host cleanup lane owns durable delivery from there.
async fn admit<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    socket: WebSocketStream<ProofBudget<S>>,
    lift: BudgetLift,
    api: Api,
    address: IpAddr,
    source: OwnedSemaphorePermit,
    permit: OwnedSemaphorePermit,
    kind: AdmissionKind,
) -> io::Result<()> {
    // The acceptor current now, as on the TCP listener: a rotated leaf
    // applies from the next handshake (#559). Before the listeners start
    // there is no leaf to serve, so nothing can be admitted.
    let (tls, recovery) = match kind {
        AdmissionKind::Host => require_acceptor(api.hosts.current_acceptor_with_recovery())?,
        AdmissionKind::Device => (require_acceptor(api.hosts.current_acceptor())?, None),
    };
    let carrier = WebSocketCarrier::new(socket).into_carrier();
    let accepted = if let Some(service) = recovery {
        match remote_tls::accept_over_recovery_aware(carrier, &tls).await {
            Ok(remote_tls::AcceptedOver::Recovery(connection)) => {
                // The recovery service bounds what it reads itself: two frames of at most
                // 32 KiB, five seconds each, twenty in all, as on the TCP/TLS listener.
                // That is up to three times as long as a handshake, so the exchange
                // trades its link handshake slots for recovery slots: recovery pressure
                // can never starve link admission. Taking a slot spends one of the
                // source's recovery budget, so silent holds are not free; the first
                // request must come within `RECOVERY_FIRST_FRAME`; and the peer never
                // proved a key, so its read budget is raised for the exchange, not
                // lifted. Without budget or a free slot the peer is closed, as a
                // refused handshake would be.
                if !service.admit_source(address) {
                    log_recovery_refusal(&api, "its network's recovery budget is spent");
                    return Ok(());
                }
                let (Some(recovery_source), Ok(recovery)) = (
                    api.recovery_sources.reserve(address),
                    api.recovery.clone().try_acquire_owned(),
                ) else {
                    log_recovery_refusal(&api, "no recovery slot is free for it");
                    return Ok(());
                };
                drop((source, permit));
                lift.raise(RECOVERY_READ_BUDGET);
                service
                    .serve(connection.channel, address, api.recovery_first_frame)
                    .await;
                drop((recovery_source, recovery));
                return Ok(());
            }
            Ok(remote_tls::AcceptedOver::Host(connection, certificate)) => {
                Ok((connection, certificate))
            }
            Err(refused) => Err(refused),
        }
    } else {
        remote_tls::accept_over_explained(carrier, &tls).await
    };
    let (connection, certificate) = match accepted {
        Ok(accepted) => accepted,
        Err((error, refusal)) => {
            let refused = Refused::Handshake(refusal.reason);
            let certificate = refusal.certificate.as_ref();
            log_refusal(&api, address, certificate, refused, error.kind()).await;
            return Err(error);
        }
    };
    if matches!(kind, AdmissionKind::Device) {
        let links = api
            .hosts
            .device_links()?
            .ok_or(io::ErrorKind::NotConnected)?;
        let authority =
            match crate::remote_device_link::admit_within(&api.store, &connection.peer_fingerprint)
                .await
            {
                Ok(authority) => authority,
                Err(reason) => {
                    crate::remote_device_link::send_stream_close(
                        &connection.channel,
                        reason.close_code(),
                    )
                    .await;
                    return Ok(());
                }
            };
        let mesh = api
            .hosts
            .device_mesh_runtime()
            .await
            .filter(crate::plugins::PluginRuntime::device_mesh_available)
            .map(|runtime| crate::remote_device_mesh::DeviceMeshContext { runtime, address });
        lift.lift();
        return crate::remote_device_link::serve_stream(
            &connection.channel,
            authority,
            connection.peer_fingerprint,
            api.store,
            links,
            (source, permit),
            mesh,
        )
        .await;
    }
    let ledger = ledger_lookup(AuthorityGuard::admit_transport(
        api.store.clone(),
        connection.peer_fingerprint,
    ))
    .await?;
    let authority = match ledger {
        Ok(authority) => authority,
        Err(error) => {
            if crate::remote_accept::retired(&api.store, &connection.peer_fingerprint).await {
                return crate::remote_link::send_retirement(&connection.channel).await;
            }
            let certificate = Some(&certificate);
            log_refusal(&api, address, certificate, Refused::Ledger, error.kind()).await;
            return Err(error);
        }
    };
    // The peer holds an enrolled host key: from here it may send full frames.
    lift.lift();
    let link = admission_phase(
        "host greeting",
        crate::remote_link::RemoteLink::tcp_admitted(connection.channel, None).await,
    )?;
    // Proof and Hello are validated. Cleanup has its own bounded per-host
    // lane, so neither its queue nor its durable receipt may hold handshake slots.
    drop((source, permit));
    // A host that takes server path proposals can move this link onto the mesh once it
    // knows the server's link port there (#1086).
    #[cfg(feature = "mesh")]
    let mesh_capable =
        (link.peer_capabilities() & infraternal_plugin_api::channel::SERVER_PATH_PROPOSALS != 0)
            .then_some(authority.identity.host);
    admission_phase(
        "host registration",
        api.hosts
            .admit_observed(authority, link, Some(address))
            .await,
    )?;
    #[cfg(feature = "mesh")]
    if let Some(host) = mesh_capable {
        api.hosts.announce_mesh_port(host).await;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    //! The route's admission, budget and handshake capacity, driven by a
    //! host that runs the real inner leg-B TLS over a loopback WebSocket.
    use super::*;
    use crate::remote_runtime::RemoteListeners;
    use infraternal_agent::{
        channel::Channel,
        remote_tls::{Identity, TcpTls},
        transport::Receive,
    };
    use infraternal_protocol::{DecodedMuxedFrame, Frame, encode_muxed_frame_into};
    use openssl::x509::X509;
    use std::net::SocketAddr;
    use uuid::Uuid;

    /// A listener without a TLS acceptor refuses before starting mutual TLS, while a
    /// poisoned listener lock stays an internal error instead of `NotConnected`.
    #[test]
    fn missing_https_tls_acceptor_is_not_connected() {
        let error = require_acceptor::<()>(Ok(None)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        let poisoned = require_acceptor::<()>(Err(io::Error::other("poisoned"))).unwrap_err();
        assert_eq!(poisoned.kind(), io::ErrorKind::Other);
    }

    /// Serve `app` on loopback, dial `path` as a WebSocket client, and return the HTTP
    /// refusal status and optional `NOT_READY_HEADER` value.
    async fn refused_upgrade(app: Router, path: &str) -> (StatusCode, Option<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let tcp = tokio::net::TcpStream::connect(endpoint).await.unwrap();
        let error = tokio_tungstenite::client_async(format!("ws://{endpoint}{path}"), tcp)
            .await
            .unwrap_err();
        task.abort();
        let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
            panic!("expected an HTTP refusal, got {error:?}");
        };
        let marker = response
            .headers()
            .get(NOT_READY_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        (response.status(), marker)
    }

    /// Before the CA and listeners exist, `/remote/agent` refuses the upgrade with the marked
    /// 503 instead of accepting it and closing the inner TLS socket.
    #[tokio::test]
    async fn a_server_without_a_tls_acceptor_refuses_the_upgrade_as_not_ready() {
        let (store, _pool, _host) = crate::enrollment::authority::tests::enrolled().await;
        let (status, marker) =
            refused_upgrade(router(RemoteHosts::default(), store), "/remote/agent").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(marker.as_deref(), Some(NOT_READY_VALUE));
    }

    /// Before the CA and device link registry exist, `/remote/device` refuses the upgrade with
    /// the marked 503 as well (#1073).
    #[tokio::test]
    async fn a_server_without_device_links_refuses_the_device_upgrade_as_not_ready() {
        let (store, _pool, _host) = crate::enrollment::authority::tests::enrolled().await;
        let (status, marker) =
            refused_upgrade(router(RemoteHosts::default(), store), "/remote/device").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(marker.as_deref(), Some(NOT_READY_VALUE));
    }

    /// A poisoned listener lock is a 500 server error on both `/remote/agent` and
    /// `/remote/device`, never the marked "not ready" 503 (#1073).
    #[tokio::test]
    async fn a_poisoned_listener_lock_returns_internal_server_error_not_not_ready() {
        let (store, _pool, _host) = crate::enrollment::authority::tests::enrolled().await;
        let hosts = RemoteHosts::default();
        hosts.poison_listener_lock_for_test();
        for path in ["/remote/agent", "/remote/device"] {
            let (status, marker) =
                refused_upgrade(router(hosts.clone(), store.clone()), path).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
            assert_eq!(marker, None, "{path}");
        }
    }

    /// Per-source and global admission limits refuse with 429 before the not-ready check, so
    /// unauthenticated floods hit the limits first (#1073).
    #[tokio::test]
    async fn admission_limits_refuse_before_the_not_ready_check() {
        let (store, _pool, _host) = crate::enrollment::authority::tests::enrolled().await;
        for (admission_slots, source_slots, label) in [
            (0, 4, "global admission limit"),
            (64, 0, "per-source admission limit"),
        ] {
            let app = Router::new()
                .route("/remote/agent", get(upgrade))
                .route("/remote/device", get(upgrade_device))
                .with_state(Api::new(
                    RemoteHosts::default(),
                    store.clone(),
                    Arc::new(Semaphore::new(admission_slots)),
                    Arc::new(crate::remote_admission::SourceSlots::new(source_slots)),
                    Arc::default(),
                ));
            let (status, marker) = refused_upgrade(app, "/remote/agent").await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{label}");
            assert_eq!(marker, None, "{label}");
        }
    }

    /// A ledger deadline is distinct from an enrollment refusal or retirement lookup.
    #[tokio::test(start_paused = true)]
    async fn https_ledger_deadline_is_timed_out() {
        let timeout = ledger_lookup(std::future::pending::<io::Result<()>>())
            .await
            .unwrap_err();
        assert_eq!(timeout.kind(), io::ErrorKind::TimedOut);
        let refusal = ledger_lookup(std::future::ready(Err::<(), _>(
            io::ErrorKind::PermissionDenied.into(),
        )))
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
    }

    /// A `/remote/agent` route on plain loopback HTTP (as behind a reverse
    /// proxy) whose inner TLS uses the acceptor of real leg-B listeners.
    pub(crate) struct Route {
        /// Where the route listens.
        pub(crate) endpoint: SocketAddr,
        /// Keeps the leg-B listeners, and so the current acceptor, alive.
        _listeners: RemoteListeners,
        /// The HTTP server task, aborted on drop.
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Route {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    /// Serve `api` with leg-B listeners that present `leaf` and trust `root`.
    async fn serve(api: Api, leaf: &Identity, root: &X509) -> Route {
        let listeners = RemoteListeners::start(
            "127.0.0.1:0".parse().unwrap(),
            leaf,
            std::slice::from_ref(root),
            api.store.clone(),
            api.hosts.clone(),
        )
        .await
        .unwrap();
        let router = Router::new()
            .route("/remote/agent", get(upgrade))
            .with_state(api);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Route {
            endpoint,
            _listeners: listeners,
            server,
        }
    }

    /// Serve a route over `store` and `hosts` with the given handshake slots.
    pub(crate) async fn route(
        store: EnrollmentStore,
        hosts: RemoteHosts,
        admission: Arc<Semaphore>,
        sources: Arc<crate::remote_admission::SourceSlots>,
        leaf: &Identity,
        root: &X509,
    ) -> Route {
        let api = Api::new(hosts, store, admission, sources, Arc::default());
        serve(api, leaf, root).await
    }

    /// The host side of one `/remote/agent` link, as a real infraternal agent
    /// holds it: the inner leg-B TLS channel and its frame decoder.
    pub(crate) struct HostLink {
        /// The inner TLS channel.
        pub(crate) channel: TcpTls,
        /// Decodes frames from the channel.
        receive: Receive,
    }

    impl HostLink {
        /// Upgrade `ws://endpoint/remote/agent` and run leg-B TLS inside it
        /// as `identity`, trusting `root` for the server `localhost`.
        pub(crate) async fn dial(
            endpoint: SocketAddr,
            identity: &Identity,
            root: &X509,
        ) -> io::Result<Self> {
            let tcp = tokio::net::TcpStream::connect(endpoint).await?;
            let (socket, _) = tokio_tungstenite::client_async_with_config(
                format!("ws://{endpoint}/remote/agent"),
                tcp,
                Some(carrier_config()),
            )
            .await
            .map_err(io::Error::other)?;
            let config = remote_tls::client_config(identity, std::slice::from_ref(root))?;
            let connection = remote_tls::dial_over(
                WebSocketCarrier::new(socket).into_carrier(),
                "localhost",
                &config,
            )
            .await?;
            Ok(Self {
                channel: connection.channel,
                receive: Receive::default(),
            })
        }

        /// Write one control-stream frame.
        pub(crate) async fn send(&self, frame: &Frame<'_>) -> io::Result<()> {
            let mut bytes = Vec::new();
            encode_muxed_frame_into(0, frame, &mut bytes)
                .map_err(|_| io::ErrorKind::InvalidData)?;
            self.channel.write(&bytes).await
        }

        /// Read the next frame from the server.
        pub(crate) async fn next(&mut self) -> io::Result<DecodedMuxedFrame<'_>> {
            self.receive.next(&self.channel).await
        }
    }

    /// The Hello an infraternal agent sends first.
    pub(crate) fn hello(client_info: &str) -> Frame<'_> {
        Frame::Hello {
            version: 1,
            caps: 0,
            client_info,
        }
    }

    /// A validated cleanup link must return both handshake permits before
    /// its durable receipt. Receiving the revoke request is the ordering fence.
    #[tokio::test]
    async fn websocket_cleanup_returns_handshake_slots_before_receipt() {
        let (leaf, node, root, _) = crate::remote_runtime::tests::identities();
        let (store, pool, host, _) =
            crate::remote_runtime::tests::revocation::admitted_store(&node, &root).await;
        let person = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users(id,username,owner,recovery_hash) VALUES (?,'cleanup',0,'test')",
        )
        .bind(person.to_string())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE remote_hosts SET owner_id=? WHERE id=?")
            .bind(person.to_string())
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id) VALUES (?,?)")
            .bind(host.as_bytes().as_slice())
            .bind(person.to_string())
            .execute(&pool)
            .await
            .unwrap();
        let global = Arc::new(Semaphore::new(1));
        let sources = Arc::new(crate::remote_admission::SourceSlots::new(1));
        let address: IpAddr = "127.0.0.1".parse().unwrap();
        let route = route(
            store,
            RemoteHosts::default(),
            global.clone(),
            sources.clone(),
            &leaf,
            &root,
        )
        .await;
        let mut link = HostLink::dial(route.endpoint, &node, &root).await.unwrap();
        link.send(&hello("cleanup-admission-test")).await.unwrap();
        assert!(matches!(
            link.next().await.unwrap().frame,
            Frame::Hello { .. }
        ));
        let request = link.next().await.unwrap();
        assert!(
            matches!(
                request.frame,
                Frame::Call {
                    action_id: "terminal.login.revoke",
                    ..
                }
            ),
            "expected cleanup request before receipt"
        );
        assert_eq!(
            global.available_permits(),
            1,
            "cleanup retained global handshake slot"
        );
        assert!(
            sources.reserve(address).is_some(),
            "cleanup retained source handshake slot"
        );
    }

    /// #719: a certificate of another authority and one the ledger does not know are each
    /// refused by the route, and each writes the line that names it.
    #[tokio::test]
    async fn both_kinds_of_refusal_write_the_described_line() {
        let (leaf, node, root, _) = crate::remote_runtime::tests::identities();
        let (_, stranger, _, _) = crate::remote_runtime::tests::identities();
        let (store, _pool, _host) = crate::enrollment::authority::tests::enrolled().await;
        let refusals = Arc::<LinkRefusals>::default();
        let api = Api::new(
            RemoteHosts::default(),
            store,
            Arc::new(Semaphore::new(2)),
            Arc::new(crate::remote_admission::SourceSlots::new(2)),
            refusals.clone(),
        );
        let route = serve(api, &leaf, &root).await;
        for (identity, expected) in [
            (
                &stranger,
                "during mutual TLS (PermissionDenied): unknown certificate authority;",
            ),
            (
                &node,
                "during enrolled certificate lookup (PermissionDenied): certificate not on record;",
            ),
        ] {
            let before = refusals.1.lock().unwrap().len();
            // TLS 1.3 lets the dialling side finish before the server has judged it.
            let link = HostLink::dial(route.endpoint, identity, &root).await;
            let written = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(line) = refusals.1.lock().unwrap().get(before) {
                        return line.clone();
                    }
                    // sleep: polls the log, which the route writes after the dial ends.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the refusal is logged");
            drop(link);
            assert!(written.contains(expected), "{written}");
            assert!(written.contains("peer 127.0.0.1;"), "{written}");
            assert!(written.contains(" sha256 "), "{written}");
        }
    }

    /// The budget hands out at most its size, refuses the next read, and
    /// passes every byte once lifted, without losing any in between.
    #[tokio::test]
    async fn proof_budget_caps_reads_until_lifted() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer, local) = tokio::io::duplex(64);
        let (mut budget, lift) = ProofBudget::new(local, 4);
        peer.write_all(b"abcdefgh").await.unwrap();
        let mut read = [0; 8];
        assert_eq!(budget.read(&mut read).await.unwrap(), 4);
        assert_eq!(&read[..4], b"abcd");
        assert_eq!(
            budget.read(&mut read).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        lift.lift();
        assert_eq!(budget.read(&mut read).await.unwrap(), 4);
        assert_eq!(&read[..4], b"efgh");
    }

    /// A raise lets an unproved peer read exactly that many more bytes, then
    /// the cap applies again; only a lift removes it (#1053).
    #[tokio::test]
    async fn proof_budget_raise_adds_a_bounded_amount() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer, local) = tokio::io::duplex(64);
        let (mut budget, lift) = ProofBudget::new(local, 2);
        peer.write_all(b"abcdefgh").await.unwrap();
        let mut read = [0; 8];
        assert_eq!(budget.read(&mut read).await.unwrap(), 2);
        lift.raise(3);
        assert_eq!(budget.read(&mut read).await.unwrap(), 3);
        assert_eq!(&read[..3], b"cde");
        assert_eq!(
            budget.read(&mut read).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// #572 finding 6: a peer that has not been admitted may not make the
    /// server buffer a whole WebSocket message. The test announces a binary
    /// message just under the carrier's limit and sends 32 KiB of it. The
    /// server must drop the socket once it has read a TLS client flight's
    /// worth of bytes, long before the 5 s handshake deadline, and return its
    /// handshake slots.
    #[tokio::test]
    async fn unproved_peer_is_cut_off_after_a_client_flights_worth_of_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (leaf, _node, root, _) = crate::remote_runtime::tests::identities();
        let (store, _pool, _host) = crate::enrollment::authority::tests::enrolled().await;
        let global = Arc::new(Semaphore::new(1));
        let route = route(
            store,
            RemoteHosts::default(),
            global.clone(),
            Arc::new(crate::remote_admission::SourceSlots::new(1)),
            &leaf,
            &root,
        )
        .await;
        let tcp = tokio::net::TcpStream::connect(route.endpoint)
            .await
            .unwrap();
        let (mut socket, _) =
            tokio_tungstenite::client_async(format!("ws://{}/remote/agent", route.endpoint), tcp)
                .await
                .unwrap();
        // Write the frame by hand: FIN + binary, masked, 16-bit length just
        // under the carrier limit, a zero mask key, then 32 KiB of payload.
        let tcp = socket.get_mut();
        let mut header = vec![0x82, 0x80 | 0x7e];
        header.extend_from_slice(&u16::try_from(60 * 1024).unwrap().to_be_bytes());
        header.extend_from_slice(&[0; 4]);
        tcp.write_all(&header).await.unwrap();
        // The server may reset the stream while we write; that is the result
        // we want, so write errors are ignored here and judged by the read.
        let _ = tcp.write_all(&vec![0x16; 32 * 1024]).await;
        let mut byte = [0; 1];
        let closed = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut byte)).await;
        assert!(
            matches!(closed, Ok(Ok(0) | Err(_))),
            "server kept buffering an unproved message: {closed:?}"
        );
        // The permit returns when the admission task ends; give it a moment.
        tokio::time::timeout(Duration::from_secs(2), async {
            while global.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("handshake slot returned after the cut-off");
    }
}

/// The removal outbox delivers the uninstall after the receipt (#409).
#[cfg(test)]
#[path = "remote_removal_outbox_tests.rs"]
mod removal_outbox_tests;
