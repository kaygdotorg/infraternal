//! Ciphertext-only browser mesh relay entrance and fail-closed lease gate (D163, D427, D432, #580).
//!
//! Mesh builds without remote transport expose just the paths. Tests also build the
//! handlers so local refusals are covered without connecting to a device.
//!
//! ## Zero-visibility server boundary (D427, D432)
//!
//! This module owns **no** `WireGuard` private key and never decrypts browser traffic. The
//! `infraternal-browser-peer` crate is not linked into `infraternal-server`, making server-side
//! tunnel termination impossible at compile time.
//!
//! ## Route mounting & live revocation (CE J1689 P1 #1, #3)
//!
//! The server mounts these routes; a browser uses them only behind Settings → Developer →
//! Browser mesh peer (D423) until the owner turns the path on by default.
//! - `POST /v1/mesh/browser-lease` enforces update freeze (`crate::update_activity::frozen()`),
//!   same-origin, authenticated session cookie, verified [`ClientAddress`], explicit refusal of
//!   the server's own embedded host (until the owner settles the D427 embedded-key boundary),
//!   then the checks of a terminal open on the server path
//!   ([`crate::websocket::browser_terminal`]). It hands the grant to the target node over its
//!   leg B (`browser_peer.open`), links the node into the relay table, and signs the lease. A
//!   host whose infraternal agent is offline or does not serve browser peers gets `503`.
//! - `GET /v1/mesh/browser-pin` returns the target node's composite browser identity key,
//!   which the node reported over its authenticated leg B, so the tab can pin it before it asks
//!   for a lease (the lease response never carries it).
//! - `GET /v1/mesh/browser-relay` requires a live authenticated session cookie before upgrade,
//!   subscribes to `Auth::revocation_events` atomically before re-checking the session (so real
//!   `Auth::logout`, account removal, and permission withdrawal close live streams immediately),
//!   passes the verified `(account_id, session_id)` scope into `StreamAcceptor::serve_browser`,
//!   and forwards opaque `WireGuard` ciphertext only.
//!
//! ## The browser extension's path (#580 U7a-1, #784)
//!
//! The extension's worker sends an extension Origin and no cookie, so it cannot use the checks
//! above. Next to them, and without loosening them, it has its own:
//! - The product tab mints a one-use terminal ticket for a linked browser profile
//!   (`POST /v1/mesh/browser-extension/terminal`, `crate::auth` extension profiles).
//! - `POST /v1/mesh/browser-extension/pin` and `POST /v1/mesh/browser-lease` accept
//!   `authorization: Infraternal-Extension <ticket>` plus `x-infraternal-proof`, the profile
//!   key's composite signature over the action, the ticket and the exact body
//!   (`Auth::extension_terminal`). The pin leaves the ticket; the lease spends it, then runs
//!   every check a cookie lease runs, against the web session that approved the profile. Its
//!   lease's session scope is the profile's ([`crate::auth::extension_profile_scope`]).
//! - `GET /v1/mesh/browser-relay` from an extension Origin carries no cookie: the verified lease
//!   is the only credential, and the stream is admitted only when its scope is a live profile's.
//!   It ends when that profile is removed or its approving web session ends.

//!
//! ## Node carriage (#580 U6/N1)
//!
//! The relay table lives in this process. Each target node is attached to it once as a
//! [`infraternal_plugin_relay::relay::LocalRelayPeer`] under its host id, and a
//! [`NodeBridge`] task copies each linked pair's datagrams between that peer and the node's
//! leg-B connection ([`infraternal_protocol::Frame::BrowserPeer`]). The bridge sees only the
//! post-quantum handshake fragments and `WireGuard` ciphertext. WSS and leg B are both ordered
//! and reliable, so nothing is lost between the browser and the node on this route.

/// Route names shared with mesh builds that have no remote transport.
mod paths;
pub use paths::{
    BROWSER_EXTENSION_PIN_PATH, BROWSER_LEASE_PATH, BROWSER_PIN_PATH, BROWSER_RELAY_PATH,
};

use crate::{auth::Auth, runtime::ClientAddress, websocket::session_cookie};
use axum::{
    Json, Router,
    extract::{
        ConnectInfo, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::{Bytes, BytesMut};
use futures_util::{Sink, Stream};
use infraternal_plugin_relay::{
    browser_lease::{BrowserLeaseIssuer, BrowserLeaseVerifier},
    relay::{BrowserAdmissionScope, Limits, StreamAcceptor},
};
#[cfg(feature = "remote")]
use infraternal_plugin_relay::{
    relay::{LocalRelayEvent, LocalRelayPeer},
    wire::{HostId, LinkId, Notice, Token},
};
use rand::random;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

/// Maximum pre-authentication bytes accepted on `/v1/mesh/browser-relay` before admission.
const PRE_AUTH_READ_BUDGET: usize = 16 * 1024;

/// Maximum WebSocket frame/message size on `/v1/mesh/browser-relay`.
const RELAY_WS_MAX_MESSAGE: usize = 64 * 1024;

/// Maximum concurrent browser relay streams allowed per authenticated account. Every web
/// terminal has its own lease and tunnel since the server stopped relaying terminals (#893,
/// D422 as amended), so this matches the 32 terminals one `/v1/ws` socket used to carry.
const MAX_STREAMS_PER_ACCOUNT: usize = 32;

/// Relay audience name stamped into leases issued by this server.
const RELAY_AUDIENCE: &str = "infraternal-local-relay";

/// The domain of a lease's account scope, derived from the user id.
const ACCOUNT_SCOPE_DOMAIN: &[u8] = b"infraternal.browser.account.v1";

/// The domain of a cookie lease's session scope, derived from the session cookie.
const SESSION_SCOPE_DOMAIN: &[u8] = b"infraternal.browser.session.v1";

/// The header prefix that marks a request authenticated by an extension terminal ticket.
const EXTENSION_AUTHORIZATION: &str = "Infraternal-Extension ";

/// Bounded per-account active stream counter for `/v1/mesh/browser-relay`.
#[derive(Default)]
struct AccountStreamLimiter {
    counts: Mutex<HashMap<String, usize>>,
}

impl AccountStreamLimiter {
    /// Reserve one stream slot for `account_id`, returning `None` when at [`MAX_STREAMS_PER_ACCOUNT`].
    fn try_acquire(self: &Arc<Self>, account_id: &str) -> Option<AccountStreamGuard> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = counts.get(account_id).copied().unwrap_or(0);
        if current >= MAX_STREAMS_PER_ACCOUNT {
            return None;
        }
        counts.insert(account_id.to_owned(), current + 1);
        drop(counts);
        Some(AccountStreamGuard {
            limiter: Arc::clone(self),
            account_id: account_id.to_owned(),
        })
    }
}

/// Releases one account stream slot when the WebSocket handler exits.
struct AccountStreamGuard {
    limiter: Arc<AccountStreamLimiter>,
    account_id: String,
}

impl Drop for AccountStreamGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.account_id) {
            if *count <= 1 {
                counts.remove(&self.account_id);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Shared state for browser mesh lease gating and ciphertext-only relay admission.
pub(crate) struct BrowserMeshState {
    auth: Auth,
    issuer: BrowserLeaseIssuer,
    verifier: Arc<BrowserLeaseVerifier>,
    relay: StreamAcceptor,
    account_streams: Arc<AccountStreamLimiter>,
    /// The server's own embedded host, refused on these routes until D427 settles it. Kept
    /// parsed, so every check compares UUID values and no other spelling of the same id (upper
    /// case, braces, a URN) slips past it.
    local_embedded_host_id: Option<uuid::Uuid>,
    /// The terminal checks and enrolled hosts; without them every lease fails closed (`503`).
    #[cfg(all(feature = "remote", feature = "mesh"))]
    terminals: Option<crate::websocket::WebSocketState>,
    /// One relay bridge per target node, created on its first lease and gone once idle.
    #[cfg(feature = "remote")]
    bridges: Bridges,
}

/// Each node's relay bridge by host id. The bridge tasks hold it too, so one that carries no
/// pair any more removes itself (and its place in the relay table) instead of lingering.
#[cfg(feature = "remote")]
type Bridges = Arc<Mutex<HashMap<[u8; 16], NodeBridge>>>;

/// Numbers bridges, so an idle one removes only its own registry entry.
#[cfg(feature = "remote")]
static NEXT_BRIDGE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl BrowserMeshState {
    /// Create browser mesh relay state with no `WireGuard` keys and a ciphertext-only relay table.
    /// `local_embedded_host_id` is the server's own embedded host, which every route refuses.
    ///
    /// # Errors
    /// Returns an I/O error if the composite lease-signing key cannot be generated.
    pub(crate) fn new(auth: Auth, local_embedded_host_id: Option<uuid::Uuid>) -> io::Result<Self> {
        let deployment_id: [u8; 16] = random();
        let issuer = BrowserLeaseIssuer::generate(deployment_id, RELAY_AUDIENCE.to_owned())?;
        let verifier = Arc::new(issuer.verifier());
        let relay = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        Ok(Self {
            auth,
            issuer,
            verifier,
            relay,
            account_streams: Arc::new(AccountStreamLimiter::default()),
            local_embedded_host_id,
            #[cfg(all(feature = "remote", feature = "mesh"))]
            terminals: None,
            #[cfg(feature = "remote")]
            bridges: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Check terminals and reach enrolled hosts through `terminals`, so leases can be issued.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    pub(crate) fn with_terminals(mut self, terminals: crate::websocket::WebSocketState) -> Self {
        self.terminals = Some(terminals);
        self
    }

    /// Hand a new pair to the relay bridge of `host`, starting one when the host has none (or its
    /// last one stopped). The lookup and the hand-off happen under the registry lock, which an
    /// idle bridge also holds while it stops, so a pair is never handed to a bridge that is
    /// leaving. Returns the bridge carrying the pair, or `None` when the relay had no place for
    /// the host or the bridge no room for the command.
    #[cfg(feature = "remote")]
    fn add_pair(
        &self,
        host: [u8; 16],
        token: Token,
        link: u32,
        agent: crate::embedded::EmbeddedAgent,
        from_node: tokio::sync::mpsc::Receiver<Vec<u8>>,
        holder: Holder,
    ) -> Option<NodeBridge> {
        // The host's login rules, re-read for every pair each time a revision is applied.
        let rules = self.terminals.as_ref().map(|terminals| {
            let ends = Arc::clone(terminals.remote_hosts().grant_keys().ends());
            RuleWatch {
                applied: ends.subscribe_applied(),
                ends,
            }
        });
        let mut bridges = self
            .bridges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bridge = match bridges.get(&host) {
            Some(bridge) if !bridge.commands.is_closed() => bridge.clone(),
            _ => {
                let peer = self.relay.attach_local_peer(HostId(host))?;
                let bridge = NodeBridge::start(peer, Arc::clone(&self.bridges), host, rules);
                bridges.insert(host, bridge.clone());
                bridge
            }
        };
        bridge
            .commands
            .try_send(BridgeCommand::Add {
                token,
                link,
                agent,
                from_node,
                holder,
            })
            .ok()?;
        Some(bridge)
    }
}

/// The largest request body the lease and pin routes read. The largest valid body, a lease
/// that reattaches a session, is 238 bytes as the page sends it (two base64 keys, two UUIDs).
/// The cap leaves room for field order and whitespace while keeping an unauthenticated caller
/// from making the server buffer and parse up to the default 2 MiB before its ticket is
/// checked.
const MAX_BODY_BYTES: usize = 4096;

/// Mount browser mesh routes with an explicit [`BrowserMeshState`].
///
/// The HTTP routes (lease and pins) read at most [`MAX_BODY_BYTES`] (`413` past it) and answer
/// `Cache-Control: no-store`, since a lease or a pin is never to be kept by the browser or
/// anything between. The relay route is a WebSocket upgrade and gets neither.
pub(crate) fn router_with_state(state: Arc<BrowserMeshState>) -> Router {
    Router::new()
        .route(BROWSER_LEASE_PATH, post(issue_lease))
        .route(BROWSER_PIN_PATH, get(node_pin))
        .route(BROWSER_EXTENSION_PIN_PATH, post(extension_pin))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(axum::middleware::map_response(crate::auth::no_store))
        .route(BROWSER_RELAY_PATH, get(upgrade_relay))
        .with_state(state)
}

/// The browser's address inside its private per-link tunnel (never a mesh address).
#[cfg(feature = "remote")]
const LINK_BROWSER_IPV4: Ipv4Addr = Ipv4Addr::new(169, 254, 81, 2);
/// The node's address inside the private per-link tunnel.
#[cfg(feature = "remote")]
const LINK_NODE_IPV4: Ipv4Addr = Ipv4Addr::new(169, 254, 81, 1);
/// Lease lifetime: long enough for the browser to connect, short enough to bound replay.
#[cfg(feature = "remote")]
const LEASE_TTL_SECS: i64 = 60;
/// Time a node's agent has to answer `browser_peer.open` or `browser_peer.identity`.
#[cfg(feature = "remote")]
const NODE_CALL_TIME: std::time::Duration = std::time::Duration::from_secs(10);
/// Time a lease's pair has to link on the relay before the bridge gives the node link up.
#[cfg(feature = "remote")]
const LINK_TIME: std::time::Duration = std::time::Duration::from_secs(30);
/// Node datagrams queued for one browser while its relay stream has no room. A browser that lets
/// this fill has stopped reading; its pair is unlinked so it cannot hold up the bridge's other
/// pairs (each at most 1,500 bytes, so at most ~384 KiB per pair).
#[cfg(feature = "remote")]
const TO_BROWSER_QUEUE: usize = 256;

/// Leases issued and datagrams carried, for the proof counters and the operator log.
#[cfg(feature = "remote")]
pub(crate) static LEASES_ISSUED: AtomicUsize = AtomicUsize::new(0);
/// Datagrams the bridges carried from browsers to nodes.
#[cfg(feature = "remote")]
pub(crate) static DATAGRAMS_TO_NODES: AtomicUsize = AtomicUsize::new(0);
/// Datagrams the bridges carried from nodes to browsers.
#[cfg(feature = "remote")]
pub(crate) static DATAGRAMS_TO_BROWSERS: AtomicUsize = AtomicUsize::new(0);

/// Request body for `POST /v1/mesh/browser-lease`.
#[derive(Deserialize)]
struct LeaseRequest {
    /// Base64-encoded 32-byte X25519 `WireGuard` public key generated in the browser WASM core.
    wg_public_key: String,
    /// Base64-encoded `SHA-256(PROOF_DOMAIN || secret)` of the browser's one-time relay connection
    /// secret (D434: a hash commitment instead of a classical browser signature).
    proof_commitment: String,
    /// Target host identifier (a UUID); the server's own embedded host is explicitly refused.
    target_host_id: Option<String>,
    /// An existing session on that host to attach instead of opening a new shell (a tab that
    /// wakes or reconnects its terminal over the mesh).
    #[serde(default)]
    session_id: Option<String>,
}

/// Derive a canonical 16-byte scope identifier from a domain label and server-side string ID.
pub(crate) fn derive_scope_id(domain: &[u8], value: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(b":");
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Why a lease or a pin was refused: the one list of reasons the web app, the browser
/// extension and the apps all read (#893 plan r5 §2). The body says which, so a window can
/// tell an ended session from a device that is busy. An unknown reason reads `unavailable`
/// on every client, and no server text ever reaches the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(all(feature = "remote", feature = "mesh")), allow(dead_code))]
enum MeshRefusal {
    /// The terminal to attach has ended, or was never this person's. Final: the window
    /// offers a new shell.
    SessionGone,
    /// The terminal to attach started before its account was recorded, and the person's
    /// rules reach only named accounts. Final: open a new terminal.
    AccountUnconfirmed,
    /// The person's rules do not allow the account. Final.
    Permission,
    /// The device cannot end a private tunnel: the server's own device, a device whose
    /// infraternal agent does not serve browser peers, or an older agent. It may later.
    NoPrivateRoute,
    /// Anything that may pass: a busy or unreachable device, a full link table, an update.
    Unavailable,
    /// The device is short of memory for another terminal. Final for this attempt.
    HostMemoryLow,
    /// A root device without systemd opens no person logins (D354). Final.
    NoSystemd,
    /// The device could not find the account to open. Final.
    NoLogin,
    /// The device could not start a shell; trying again by hand may work.
    ResourceUnavailable,
}

impl MeshRefusal {
    /// The reason as it is sent in the body. Only the lease and pin handlers, which need
    /// `remote` and `mesh`, send one, like the enum itself.
    #[cfg_attr(not(all(feature = "remote", feature = "mesh")), allow(dead_code))]
    const fn reason(self) -> &'static str {
        match self {
            Self::SessionGone => "session_gone",
            Self::AccountUnconfirmed => "account_unconfirmed",
            Self::Permission => "permission",
            Self::NoPrivateRoute => "no_private_route",
            Self::Unavailable => "unavailable",
            Self::HostMemoryLow => "host_memory_low",
            Self::NoSystemd => "no_systemd",
            Self::NoLogin => "no_login",
            Self::ResourceUnavailable => "resource_unavailable",
        }
    }

    /// The status a refusal found by the lease checks is answered with: `410` for an ended
    /// session, `403` for what the rules refuse, `503` for everything else.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    const fn status(self) -> StatusCode {
        match self {
            Self::SessionGone => StatusCode::GONE,
            Self::AccountUnconfirmed | Self::Permission => StatusCode::FORBIDDEN,
            Self::NoPrivateRoute
            | Self::Unavailable
            | Self::HostMemoryLow
            | Self::NoSystemd
            | Self::NoLogin
            | Self::ResourceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The reason for a refused terminal check.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    const fn from_grant(refusal: crate::websocket::GrantRefusal) -> Self {
        use crate::websocket::GrantRefusal;
        match refusal {
            GrantRefusal::SessionGone => Self::SessionGone,
            GrantRefusal::AccountUnconfirmed => Self::AccountUnconfirmed,
            GrantRefusal::Permission => Self::Permission,
            GrantRefusal::Other(_) => Self::Unavailable,
        }
    }

    /// The reason for a device's failed `browser_peer.open`. Only the refusals the device
    /// names survive; a full link table, a malformed request, a lost link or any other
    /// failure is `unavailable`, so the window tries again later.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    const fn from_device(error: crate::embedded::AgentError) -> Self {
        use crate::embedded::{AgentError, BrowserPeerRefusal};
        match error {
            AgentError::Refused(BrowserPeerRefusal::Permission) => Self::Permission,
            AgentError::Refused(BrowserPeerRefusal::HostMemoryLow) => Self::HostMemoryLow,
            AgentError::Refused(BrowserPeerRefusal::NoSystemd) => Self::NoSystemd,
            AgentError::Refused(BrowserPeerRefusal::NoLogin) => Self::NoLogin,
            AgentError::Refused(BrowserPeerRefusal::ResourceUnavailable) => {
                Self::ResourceUnavailable
            }
            _ => Self::Unavailable,
        }
    }

    /// This refusal with its own status.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    fn response(self) -> Response {
        refused(self.status(), self)
    }
}

/// The answer to a refused lease or pin: `status`, the fixed message every refusal has
/// always carried, and the `reason` clients read.
fn refused(status: StatusCode, reason: MeshRefusal) -> Response {
    (
        status,
        Json(json!({ "error": "browser mesh unavailable", "reason": reason.reason() })),
    )
        .into_response()
}

/// The answer for the server's own embedded device. It has no private route: it ends no
/// browser mesh peer until it runs as a separate infraternal agent (D436, #893 plan §7), and
/// the server path it used to fall back to is gone (D422 as amended).
fn embedded_refused() -> Response {
    refused(StatusCode::FORBIDDEN, MeshRefusal::NoPrivateRoute)
}

/// The answer while the server is being updated.
fn frozen_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "error": "server update in progress", "reason": "unavailable" })),
    )
        .into_response()
}

/// The answer while a person's account is moving to a new address and the new passkey is
/// not yet made (D478 M2): no terminal opens, and the window tries again later. Only the
/// lease and pin handlers use it, which need `remote` and `mesh`.
#[cfg_attr(not(all(feature = "remote", feature = "mesh")), allow(dead_code))]
fn moving_refused() -> Response {
    refused(StatusCode::FORBIDDEN, MeshRefusal::Unavailable)
}

/// Whether a request says it is authenticated by an extension terminal ticket. Either header
/// alone is enough to choose the extension path, which then requires both: a request never
/// falls back to the cookie checks once it carries a ticket or a proof.
fn extension_request(headers: &HeaderMap) -> bool {
    headers.contains_key("x-infraternal-proof")
        || headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with(EXTENSION_AUTHORIZATION))
}

/// Whether `origin` is a browser extension's: `chrome-extension://<id>` or `moz-extension://<id>`.
fn extension_origin(origin: &str) -> bool {
    ["chrome-extension://", "moz-extension://"]
        .iter()
        .filter_map(|scheme| origin.strip_prefix(scheme))
        .any(|id| !id.is_empty() && !id.contains('/'))
}

/// Gate `POST /v1/mesh/browser-lease`. A request with an extension ticket goes to
/// [`issue_extension_lease`], once its ticket and proof headers have the right shape (before
/// the body is read); any other gets the cookie checks below, exactly as before the extension
/// path existed (the body is read as JSON first, as the extractor did).
async fn issue_lease(
    State(state): State<Arc<BrowserMeshState>>,
    client_addr: Option<axum::Extension<ClientAddress>>,
    connect: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    request: axum::extract::Request,
) -> Response {
    use axum::extract::FromRequest as _;
    if extension_request(request.headers()) {
        // A ticket or proof that cannot be right is refused before the body is read.
        if !crate::auth::extension_proof_headers_well_formed(request.headers()) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let headers = request.headers().clone();
        return match axum::body::Bytes::from_request(request, &()).await {
            Ok(body) => issue_extension_lease(&state, &headers, client_addr, connect, &body).await,
            Err(rejection) => rejection.into_response(),
        };
    }
    let headers = request.headers().clone();
    let body = match Json::<LeaseRequest>::from_request(request, &()).await {
        Ok(Json(body)) => body,
        Err(rejection) => return rejection.into_response(),
    };
    issue_cookie_lease(&state, &headers, client_addr, connect, body).await
}

/// The in-page peer's lease: standard request checks (same Origin, the session cookie), update
/// freeze and embedded-host refusal, then the terminal checks; hand the grant to the node and
/// sign the lease.
async fn issue_cookie_lease(
    state: &BrowserMeshState,
    headers: &HeaderMap,
    client_addr: Option<axum::Extension<ClientAddress>>,
    connect: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    body: LeaseRequest,
) -> Response {
    if crate::update_activity::frozen() {
        return frozen_response();
    }
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(&*state.auth.origin())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(token) = session_cookie(headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(now) = unix_seconds() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(session) = state.auth.session(token, now).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // D478 M2: during a move, no terminal path opens before the passkey for the new address.
    if !state.auth.may_open_app(&session.user_id).await {
        return moving_refused();
    }
    let _source_ip = resolve_source_ip(client_addr, connect);

    let (Ok(wg_public_key), Ok(commitment)) = (
        decode_key32(&body.wg_public_key),
        decode_key32(&body.proof_commitment),
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    // The server's own embedded device has no private route (`embedded_refused`). The id is
    // compared parsed, so no other spelling of it gets past.
    let Some(target) = body.target_host_id.as_deref() else {
        return embedded_refused();
    };
    let Ok(host) = uuid::Uuid::parse_str(target) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if state.local_embedded_host_id == Some(host) {
        return embedded_refused();
    }
    #[cfg(all(feature = "remote", feature = "mesh"))]
    {
        let Some(terminals) = state.terminals.as_ref() else {
            return refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable);
        };
        let attach = match body.session_id.as_deref().map(uuid::Uuid::parse_str) {
            None => None,
            Some(Ok(session)) => Some(session),
            Some(Err(_)) => return StatusCode::BAD_REQUEST.into_response(),
        };
        let lease = Lease {
            user: &session.user_id,
            token_hash: &crate::auth::hash(token),
            session_scope: derive_scope_id(SESSION_SCOPE_DOMAIN, token),
            host,
            attach,
            wg_public_key,
            commitment,
        };
        match issue_for_node(state, terminals, lease).await {
            Ok(body) => return Json(body).into_response(),
            Err(refusal) => return refusal.response(),
        }
    }
    // Without the remote host runtime there is no node to reach.
    #[allow(unreachable_code)]
    {
        let _ = (session, host, wg_public_key, commitment);
        refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable)
    }
}

/// The extension's lease. Instead of the Origin and the cookie, the ticket and the profile key's
/// proof over the exact body authenticate it (`Auth::extension_terminal`), and the body must name
/// the host and terminal session the ticket was minted for. The ticket is spent before anything
/// else is checked; then every check a cookie lease gets runs unchanged, against the web session
/// that approved the profile. The lease's session scope is the profile's, so only the extension
/// relay entrance admits it, and only while the profile is live.
async fn issue_extension_lease(
    state: &BrowserMeshState,
    headers: &HeaderMap,
    client_addr: Option<axum::Extension<ClientAddress>>,
    connect: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    body: &[u8],
) -> Response {
    if crate::update_activity::frozen() {
        return frozen_response();
    }
    let Ok(request) = serde_json::from_slice::<LeaseRequest>(body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (Ok(wg_public_key), Ok(commitment)) = (
        decode_key32(&request.wg_public_key),
        decode_key32(&request.proof_commitment),
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(Ok(host)) = request.target_host_id.as_deref().map(uuid::Uuid::parse_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let attach = match request.session_id.as_deref().map(uuid::Uuid::parse_str) {
        None => None,
        Some(Ok(session)) => Some(session),
        Some(Err(_)) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let terminal = match state
        .auth
        .extension_terminal(
            headers,
            crate::auth::TerminalUse::Lease { host, attach },
            body,
        )
        .await
    {
        Ok(terminal) => terminal,
        Err(status) => return status.into_response(),
    };
    // The ticket is spent. Every check below is the cookie lease's.
    // D478 M2: during a move, no terminal path opens before the passkey for the new address.
    if !state.auth.may_open_app(&terminal.user).await {
        return moving_refused();
    }
    let _source_ip = resolve_source_ip(client_addr, connect);
    if state.local_embedded_host_id == Some(host) {
        return embedded_refused();
    }
    #[cfg(all(feature = "remote", feature = "mesh"))]
    {
        let Some(terminals) = state.terminals.as_ref() else {
            return refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable);
        };
        let lease = Lease {
            user: &terminal.user,
            token_hash: &terminal.session_hash,
            session_scope: crate::auth::extension_profile_scope(&terminal.profile),
            host,
            attach,
            wg_public_key,
            commitment,
        };
        match issue_for_node(state, terminals, lease).await {
            Ok(body) => return Json(body).into_response(),
            Err(refusal) => return refusal.response(),
        }
    }
    // Without the remote host runtime there is no node to reach.
    #[allow(unreachable_code)]
    {
        let _ = (terminal, host, attach, wg_public_key, commitment);
        refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable)
    }
}

/// What one lease request asks for, after the request checks.
#[cfg(all(feature = "remote", feature = "mesh"))]
struct Lease<'a> {
    /// The account.
    user: &'a str,
    /// The hash of the web session the terminal is checked and recorded against.
    token_hash: &'a str,
    /// The lease's session scope: the cookie's for the in-page peer, the profile's for the
    /// extension. The relay entrance that admits the lease derives the same value.
    session_scope: [u8; 16],
    /// The host.
    host: uuid::Uuid,
    /// The terminal session to reattach, if any.
    attach: Option<uuid::Uuid>,
    /// The browser's `WireGuard` public key.
    wg_public_key: [u8; 32],
    /// The commitment to the browser's one-time relay connection secret.
    commitment: [u8; 32],
}

/// The node's answer to `browser_peer.open`: its link number and per-link `WireGuard` key,
/// and for a new shell the session it opened (the id the coordinator sent) and the account
/// it runs as. An older agent names neither, and its new shells are refused (#893).
#[cfg(all(feature = "remote", feature = "mesh"))]
#[derive(Deserialize)]
struct Opened {
    link: u32,
    node_wg: String,
    #[serde(default)]
    session: Option<uuid::Uuid>,
    #[serde(default)]
    account: Option<String>,
}

/// The node's answer to `browser_peer.identity`: its base64 composite public key.
#[cfg(all(feature = "remote", feature = "mesh"))]
#[derive(Deserialize)]
struct Identity {
    identity: String,
}

/// Close the link `link` a device opened for a lease that then failed. The browser never
/// learns the lease, so nothing else would close it.
#[cfg(all(feature = "remote", feature = "mesh"))]
async fn close_node(agent: &crate::embedded::EmbeddedAgent, link: u32) {
    let input = serde_json::to_vec(&json!({ "link": link })).unwrap_or_default();
    agent.forget_browser_link(link);
    let _ = tokio::time::timeout(
        NODE_CALL_TIME,
        agent.call("browser_peer.close".into(), input),
    )
    .await;
}

/// End the shell a failed opening lease may have started on its device (#893 plan r7 §1).
///
/// It is sent after every failed opening lease, whatever failed: a timeout, a device
/// refusal, or a check after the device opened it. When no shell exists it costs one
/// call and changes nothing; when the device is still opening it, the device marks the
/// open cancelled and ends the shell when the open finishes. It runs in the background,
/// so the refusal reaches the browser at once.
#[cfg(all(feature = "remote", feature = "mesh"))]
fn end_unopened(agent: &crate::embedded::EmbeddedAgent, session: uuid::Uuid) {
    let agent = agent.clone();
    tokio::spawn(async move {
        let Ok(input) = serde_json::to_vec(&session) else {
            return;
        };
        let _ =
            tokio::time::timeout(NODE_CALL_TIME, agent.call("terminal.end".into(), input)).await;
    });
}

/// Check the terminal, have the device open the link (and, for a new shell, the shell),
/// bridge it, record the new shell, and sign the lease.
///
/// The order matters (#893 plan r5 §1, r7 §1):
/// - Every refusal before the device is asked leaves nothing behind.
/// - A device without `BROWSER_PEER_CAPABILITY` is never asked: `no_private_route`.
/// - A new shell opens on the device during `browser_peer.open`, as the session id the
///   coordinator chose. Only after the device opened it, the account it reports passed the
///   coordinator's own check, the pair is bridged and the lease is signed, is the shell
///   recorded. So a failed lease leaves no session row.
/// - Any failure after `browser_peer.open` was sent closes the device's link and, for a new
///   shell, ends that shell (`end_unopened`). An attach never ends its shell.
#[cfg(all(feature = "remote", feature = "mesh"))]
async fn issue_for_node(
    state: &BrowserMeshState,
    terminals: &crate::websocket::WebSocketState,
    lease: Lease<'_>,
) -> Result<serde_json::Value, MeshRefusal> {
    let host = lease.host;
    // Read before the checks below: a revision applied after this point is re-checked when the
    // pair reaches its bridge.
    let revision = *terminals
        .remote_hosts()
        .grant_keys()
        .ends()
        .subscribe_applied()
        .borrow();
    // Holds the device's upgrade admission until this function returns (D393).
    let terminal = crate::websocket::browser_terminal(
        terminals,
        lease.user,
        lease.token_hash,
        host,
        lease.attach,
    )
    .await
    .map_err(MeshRefusal::from_grant)?;
    let agent = terminals
        .remote_hosts()
        .actor(host)
        .await
        .ok_or(MeshRefusal::Unavailable)?;
    lease_on_device(state, terminals, &lease, &terminal, &agent, revision).await
}

/// The part of [`issue_for_node`] after the terminal checks, once the device's `agent` is
/// found: everything from the capability check to the signed lease. `terminal` holds the
/// upgrade admission for the whole call.
#[cfg(all(feature = "remote", feature = "mesh"))]
async fn lease_on_device(
    state: &BrowserMeshState,
    terminals: &crate::websocket::WebSocketState,
    lease: &Lease<'_>,
    terminal: &crate::websocket::BrowserTerminal,
    agent: &crate::embedded::EmbeddedAgent,
    revision: i64,
) -> Result<serde_json::Value, MeshRefusal> {
    let host = lease.host;
    if agent.peer_capabilities() & infraternal_plugin_api::channel::BROWSER_PEER_CAPABILITY == 0 {
        return Err(MeshRefusal::NoPrivateRoute);
    }
    // A new enrollment's one-time login restore is spent before its first new shell, as the
    // server-side open did (#893). Nothing has started yet, so a failure ends nothing.
    terminal
        .spend_login_restore(terminals, agent)
        .await
        .map_err(|_| MeshRefusal::Unavailable)?;
    let pair_token: [u8; 16] = random();
    let grant = serde_json::to_vec(&json!({
        "person": terminal.person,
        // For a new shell, the id the device must open it as; for an attach, the shell.
        "session": terminal.session,
        // An attach lease must not start a shell: the node enforces this flag.
        "opens": terminal.opens,
        // `None` for a new shell: the device resolves the account and reports it.
        "account": terminal.account,
        "login": terminal.login,
        "browser_wg": BASE64.encode(lease.wg_public_key),
        "target_host": host,
        "pair_token": BASE64.encode(pair_token),
        "browser_ipv4": LINK_BROWSER_IPV4,
        "node_ipv4": LINK_NODE_IPV4,
    }))
    .map_err(|_| MeshRefusal::Unavailable)?;
    // From here on a failed opening lease ends the shell the device may have started.
    let fail = |refusal: MeshRefusal| {
        if terminal.opens {
            end_unopened(agent, terminal.session);
        }
        refusal
    };
    let reply = match tokio::time::timeout(
        NODE_CALL_TIME,
        agent.call("browser_peer.open".into(), grant),
    )
    .await
    {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => return Err(fail(MeshRefusal::from_device(error))),
        Err(_) => return Err(fail(MeshRefusal::Unavailable)),
    };
    let opened: Opened =
        serde_json::from_slice(&reply).map_err(|_| fail(MeshRefusal::Unavailable))?;
    // The device opened a link: every failure below closes it too.
    let resolved = if terminal.opens {
        // An older agent names no account: its new shell cannot be recorded as the account
        // it really runs as, so it is refused (fail closed).
        let Some(account) = opened.account.clone() else {
            close_node(agent, opened.link).await;
            return Err(fail(MeshRefusal::Permission));
        };
        Some(account)
    } else {
        None
    };
    if opened
        .session
        .is_some_and(|session| session != terminal.session)
        || (terminal.opens && opened.session.is_none())
    {
        close_node(agent, opened.link).await;
        return Err(fail(MeshRefusal::Unavailable));
    }
    let Ok(node_wg) = decode_key32(&opened.node_wg) else {
        close_node(agent, opened.link).await;
        return Err(fail(MeshRefusal::Unavailable));
    };
    let from_node = agent.browser_link(opened.link);
    let Some(bridge) = state.add_pair(
        host.into_bytes(),
        Token(pair_token),
        opened.link,
        agent.clone(),
        from_node,
        Holder {
            person: lease.user.to_owned(),
            session: terminal.session,
            revision,
        },
    ) else {
        close_node(agent, opened.link).await;
        return Err(fail(MeshRefusal::Unavailable));
    };
    let account_id = derive_scope_id(ACCOUNT_SCOPE_DOMAIN, lease.user);
    let browser_peer: [u8; 16] = random();
    let Ok((payload, signed)) = state.issuer.issue(
        account_id,
        lease.session_scope,
        HostId(host.into_bytes()),
        pair_token,
        HostId(browser_peer),
        lease.wg_public_key,
        lease.commitment,
        LEASE_TTL_SECS,
    ) else {
        bridge.remove(Token(pair_token));
        return Err(fail(MeshRefusal::Unavailable));
    };
    if let Some(account) = resolved.as_deref() {
        // The coordinator's own check of the device's account, then the record, still
        // under the admission `terminal` holds.
        if let Err(refusal) = crate::websocket::record_browser_open(
            terminals,
            lease.user,
            lease.token_hash,
            host,
            terminal,
            account,
        )
        .await
        {
            bridge.remove(Token(pair_token));
            return Err(fail(MeshRefusal::from_grant(refusal)));
        }
    }
    LEASES_ISSUED.fetch_add(1, Ordering::Relaxed);
    // Ids and counts only: no key, token, secret or terminal byte is logged.
    eprintln!(
        "Browser mesh lease issued: host {host}, link {}, session {}, {} (leases {})",
        opened.link,
        terminal.session,
        if terminal.opens {
            "new shell"
        } else {
            "attach"
        },
        LEASES_ISSUED.load(Ordering::Relaxed),
    );
    Ok(json!({
        "lease": BASE64.encode(signed),
        "pair_token": BASE64.encode(pair_token),
        "target_host_id": BASE64.encode(host.into_bytes()),
        "server_wg_public_key": BASE64.encode(node_wg),
        "browser_ipv4": LINK_BROWSER_IPV4.to_string(),
        "server_ipv4": LINK_NODE_IPV4.to_string(),
        "relay_path": BROWSER_RELAY_PATH,
        "expires_at": payload.expires_at,
        "session_id": terminal.session,
    }))
}

/// The `host_id` value of a `GET /v1/mesh/browser-pin` query (a UUID needs no percent decoding).
fn pin_host(query: Option<&str>) -> Option<&str> {
    query?
        .split('&')
        .find_map(|pair| pair.strip_prefix("host_id="))
}

/// Return the target node's composite browser identity key for the signed-in owner of the
/// host, as the node reported it over its authenticated leg B. The tab pins this key before it
/// asks for a lease; the lease response never carries it, so a lease cannot name a node key the
/// tab did not already pin. (Interim source until the D449 roster reaches the tab, #580 U5.)
async fn node_pin(
    State(state): State<Arc<BrowserMeshState>>,
    headers: HeaderMap,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    let Some(Ok(host)) = pin_host(query.as_deref()).map(uuid::Uuid::parse_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(token) = session_cookie(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(now) = unix_seconds() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(session) = state.auth.session(token, now).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // D478 M2: during a move, no terminal path opens before the passkey for the new address.
    if !state.auth.may_open_app(&session.user_id).await {
        return moving_refused();
    }
    pin_reply(&state, &session.user_id, host).await
}

/// The extension's read of a node's key to pin, authenticated like its lease (ticket and proof
/// over the exact body `{"host_id": "<uuid>"}`, which must name the ticket's host) but without
/// spending the ticket. Answers what `GET /v1/mesh/browser-pin` answers. A request whose ticket
/// or proof header is missing or malformed is refused before its body is read.
async fn extension_pin(
    State(state): State<Arc<BrowserMeshState>>,
    request: axum::extract::Request,
) -> Response {
    use axum::extract::FromRequest as _;
    /// The one field the pin body carries.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PinRequest {
        host_id: String,
    }
    if !crate::auth::extension_proof_headers_well_formed(request.headers()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let headers = request.headers().clone();
    let body = match axum::body::Bytes::from_request(request, &()).await {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
    };
    let Ok(request) = serde_json::from_slice::<PinRequest>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(host) = uuid::Uuid::parse_str(&request.host_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let terminal = match state
        .auth
        .extension_terminal(&headers, crate::auth::TerminalUse::Pin { host }, &body)
        .await
    {
        Ok(terminal) => terminal,
        Err(status) => return status.into_response(),
    };
    // D478 M2: during a move, no terminal path opens before the passkey for the new address.
    if !state.auth.may_open_app(&terminal.user).await {
        return moving_refused();
    }
    pin_reply(&state, &terminal.user, host).await
}

/// The checks and the answer both pin routes share once the caller and the parsed `host` are
/// known: the server's own embedded host is refused (compared as a UUID, whatever spelling
/// the request used), the host must be `user`'s, its device must end browser peers
/// (`BROWSER_PEER_CAPABILITY`, else `no_private_route` before it is asked anything), and it
/// must report its key.
#[cfg(feature = "remote")]
async fn pin_reply(state: &BrowserMeshState, user: &str, host: uuid::Uuid) -> Response {
    if state.local_embedded_host_id == Some(host) {
        return embedded_refused();
    }
    let Some(terminals) = state.terminals.as_ref() else {
        return refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable);
    };
    // Another person's device is refused like a missing one, saying nothing about it.
    if !terminals.owns_host(user, host).await {
        return refused(StatusCode::FORBIDDEN, MeshRefusal::Unavailable);
    }
    let Some(agent) = terminals.remote_hosts().actor(host).await else {
        return refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable);
    };
    pin_from_device(&agent, host).await
}

/// Without remote transport, keep the embedded-device refusal and fail closed for other pins.
#[cfg(not(feature = "remote"))]
fn pin_reply(
    state: &BrowserMeshState,
    _user: &str,
    host: uuid::Uuid,
) -> std::future::Ready<Response> {
    std::future::ready(if state.local_embedded_host_id == Some(host) {
        embedded_refused()
    } else {
        refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable)
    })
}

/// The part of [`pin_reply`] that asks the device `agent` of `host` for its key. A device
/// without `BROWSER_PEER_CAPABILITY` is never asked: it answers `no_private_route`.
#[cfg(all(feature = "remote", feature = "mesh"))]
async fn pin_from_device(agent: &crate::embedded::EmbeddedAgent, host: uuid::Uuid) -> Response {
    if agent.peer_capabilities() & infraternal_plugin_api::channel::BROWSER_PEER_CAPABILITY == 0 {
        return MeshRefusal::NoPrivateRoute.response();
    }
    let reply = tokio::time::timeout(
        NODE_CALL_TIME,
        agent.call("browser_peer.identity".into(), b"{}".to_vec()),
    )
    .await;
    let Some(identity) = reply
        .ok()
        .and_then(Result::ok)
        .and_then(|reply| serde_json::from_slice::<Identity>(&reply).ok())
        .filter(|identity| {
            BASE64
                .decode(&identity.identity)
                .is_ok_and(|key| key.len() == infraternal_sig::PUBLIC_KEY_BYTES)
        })
    else {
        return refused(StatusCode::SERVICE_UNAVAILABLE, MeshRefusal::Unavailable);
    };
    Json(json!({
        "host_id": BASE64.encode(host.into_bytes()),
        "identity": identity.identity,
    }))
    .into_response()
}

/// What the bridge task of one node is asked to do.
#[cfg(feature = "remote")]
enum BridgeCommand {
    /// Carry a new pair: request `token` on the relay and copy its datagrams to and from the
    /// node's `link` on `agent`.
    Add {
        token: Token,
        link: u32,
        agent: crate::embedded::EmbeddedAgent,
        from_node: tokio::sync::mpsc::Receiver<Vec<u8>>,
        holder: Holder,
    },
    /// Stop carrying `token` before it linked (its lease could not be signed).
    Remove(Token),
}

/// Whose terminal a pair carries, so the bridge can ask whether the host's login rules still
/// allow it (#580 Q4).
#[cfg(feature = "remote")]
#[derive(Clone)]
pub(crate) struct Holder {
    /// The signed-in person (their user id).
    pub(crate) person: String,
    /// The terminal session the link opened or attached.
    pub(crate) session: uuid::Uuid,
    /// The rule revision already applied when the lease began its checks. A pair that reaches
    /// its bridge after a newer one was applied is checked again at once, so a rule withdrawn
    /// while the lease was being issued is never missed.
    pub(crate) revision: i64,
}

/// The login rules a bridge follows: a receiver that changes each time a rule revision has been
/// applied, and the record that answers whether a person may still use a shell's account.
#[cfg(feature = "remote")]
pub(crate) struct RuleWatch {
    /// Changes once per applied revision (`NodeEnds::subscribe_applied`).
    pub(crate) applied: tokio::sync::watch::Receiver<i64>,
    /// Answers `account_verdict`, the same question the server path asks of its terminals.
    pub(crate) ends: Arc<crate::node_sign_in::NodeEnds>,
}

/// The relay bridge of one target node: its handle.
#[derive(Clone)]
#[cfg(feature = "remote")]
pub(crate) struct NodeBridge {
    commands: tokio::sync::mpsc::Sender<BridgeCommand>,
    /// This bridge's number, so it removes only its own entry from `Bridges`.
    id: u64,
}

#[cfg(feature = "remote")]
impl NodeBridge {
    /// Start the bridge task that owns `peer`, the node's place in the relay table, as the
    /// bridge of `host` in `registry` (which the task leaves once it carries no pair). With
    /// `rules`, every applied login-rule revision ends the pairs the rules no longer allow.
    fn start(
        peer: LocalRelayPeer,
        registry: Bridges,
        host: [u8; 16],
        rules: Option<RuleWatch>,
    ) -> Self {
        let (commands, receiver) = tokio::sync::mpsc::channel(64);
        let id = NEXT_BRIDGE.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(run_bridge(peer, receiver, registry, host, id, rules));
        Self { commands, id }
    }

    /// Ask the bridge to carry a new pair without the registry lock; `false` when the bridge is
    /// gone or busy. Tests only: the server hands pairs over with `BrowserMeshState::add_pair`.
    #[cfg(all(test, feature = "remote"))]
    fn add(
        &self,
        token: Token,
        link: u32,
        agent: crate::embedded::EmbeddedAgent,
        from_node: tokio::sync::mpsc::Receiver<Vec<u8>>,
        holder: Holder,
    ) -> bool {
        self.commands
            .try_send(BridgeCommand::Add {
                token,
                link,
                agent,
                from_node,
                holder,
            })
            .is_ok()
    }

    /// Stop carrying a pair that never linked.
    fn remove(&self, token: Token) {
        let _ = self.commands.try_send(BridgeCommand::Remove(token));
    }
}

/// One pair the bridge carries.
#[cfg(feature = "remote")]
struct Pair {
    /// The node's link for this pair.
    link: u32,
    /// The node's agent connection.
    agent: crate::embedded::EmbeddedAgent,
    /// The relay link once both ends asked for the token.
    relay: Option<LinkId>,
    /// The browser's own queue once linked; its writer task waits for the relay's room so the
    /// bridge loop never does.
    to_browser: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    /// Stops that writer task.
    writer: Option<tokio::task::AbortHandle>,
    /// Whose terminal this is, checked again whenever the host's login rules change.
    holder: Holder,
    /// When the pair must have linked by.
    deadline: tokio::time::Instant,
    /// Stops the task that reads the node's datagrams for this pair.
    reader: tokio::task::AbortHandle,
}

/// Copy datagrams between the relay table and the node's links until no lease uses the bridge
/// any more. Datagrams from a node reach the loop through one shared queue so the relay peer has
/// one owner. With `rules`, each applied login-rule revision ends the pairs whose terminal the
/// person's rules no longer allow, as the server path ends its own terminal streams (#580 Q4).
#[cfg(feature = "remote")]
async fn run_bridge(
    mut peer: LocalRelayPeer,
    mut commands: tokio::sync::mpsc::Receiver<BridgeCommand>,
    registry: Bridges,
    host: [u8; 16],
    id: u64,
    rules: Option<RuleWatch>,
) {
    {
        let (to_relay, mut from_nodes) = tokio::sync::mpsc::channel::<(Token, Vec<u8>)>(512);
        let mut pairs: HashMap<Token, Pair> = HashMap::new();
        let mut by_relay: HashMap<u32, Token> = HashMap::new();
        // Pairs a rule check found withdrawn. The checks run in their own task, so a slow
        // database read never holds up the datagrams of other pairs.
        let (withdraw, mut withdrawn) = tokio::sync::mpsc::channel::<Token>(64);
        let (mut applied, ends) = match rules {
            Some(rules) => (Some(rules.applied), Some(rules.ends)),
            None => (None, None),
        };
        loop {
            if pairs.is_empty() {
                // Idle: leave unless a pair is already on its way. New pairs are handed over
                // only under this lock, so once the queue is seen empty and closed here no
                // pair can be lost. The relay place goes before the lock does, so the next
                // lease for this host can attach a fresh bridge at once.
                let mut bridges = registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if commands.is_empty() {
                    commands.close();
                    if bridges.get(&host).is_some_and(|bridge| bridge.id == id) {
                        bridges.remove(&host);
                    }
                    drop(peer);
                    drop(bridges);
                    return;
                }
            }
            let next_deadline = pairs
                .values()
                .filter(|pair| pair.relay.is_none())
                .map(|pair| pair.deadline)
                .min();
            tokio::select! {
                command = commands.recv() => match command {
                    None => break,
                    Some(BridgeCommand::Add { token, link, agent, mut from_node, holder }) => {
                        if !peer.link(token) {
                            close_pair(Pair { link, agent, relay: None, to_browser: None, writer: None, holder, deadline: tokio::time::Instant::now(), reader: tokio::spawn(async {}).abort_handle() });
                            continue;
                        }
                        let forward = to_relay.clone();
                        let reader = tokio::spawn(async move {
                            while let Some(bytes) = from_node.recv().await {
                                if forward.send((token, bytes)).await.is_err() {
                                    break;
                                }
                            }
                            // The node's link ended (its agent left): say so once with an empty datagram.
                            let _ = forward.send((token, Vec::new())).await;
                        })
                        .abort_handle();
                        // A rule revision applied since the lease began its checks may already
                        // withdraw this terminal: check it now rather than wait for the next one.
                        if let (Some(applied), Some(ends)) = (applied.as_ref(), ends.as_ref())
                            && *applied.borrow() != holder.revision
                        {
                            check_rules(Arc::clone(ends), host, vec![(token, holder.clone())], withdraw.clone());
                        }
                        pairs.insert(token, Pair { link, agent, relay: None, to_browser: None, writer: None, holder, deadline: tokio::time::Instant::now() + LINK_TIME, reader });
                    }
                    Some(BridgeCommand::Remove(token)) => {
                        if let Some(pair) = pairs.remove(&token) {
                            let _ = peer.unlink(token);
                            close_pair(pair);
                        }
                    }
                },
                changed = async {
                    match applied.as_mut() {
                        Some(applied) => applied.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (Ok(()), Some(ends)) = (changed, ends.as_ref()) else {
                        // No rule engine any more: nothing will be applied again.
                        applied = None;
                        continue;
                    };
                    // The same question the server path asks of its terminal streams: does the
                    // person's rule set, read now, still allow the account this shell runs as?
                    // A verdict that could not be read changes nothing until the next revision.
                    let checks: Vec<(Token, Holder)> =
                        pairs.iter().map(|(token, pair)| (*token, pair.holder.clone())).collect();
                    check_rules(Arc::clone(ends), host, checks, withdraw.clone());
                }
                Some(token) = withdrawn.recv() => {
                    // The host's login rules no longer allow this terminal: end it, as the server
                    // path ends a stream whose rule was withdrawn. The browser falls back, and
                    // the server path refuses it under the same rules.
                    if let Some(pair) = pairs.remove(&token) {
                        if let Some(id) = pair.relay {
                            by_relay.remove(&id.0);
                        }
                        eprintln!("Browser mesh link {} ended: the host's login rules changed", pair.link);
                        let _ = peer.unlink(token);
                        close_pair(pair);
                    }
                }
                event = peer.recv() => match event {
                    None => break,
                    Some(LocalRelayEvent::Notice(Notice::Linked { token, id })) => {
                        if let Some(pair) = pairs.get_mut(&token) {
                            pair.relay = Some(id);
                            by_relay.insert(id.0, token);
                            let (queue, mut queued) = tokio::sync::mpsc::channel::<Vec<u8>>(TO_BROWSER_QUEUE);
                            let sender = peer.sender();
                            pair.writer = Some(
                                tokio::spawn(async move {
                                    while let Some(bytes) = queued.recv().await {
                                        // Waits for this browser's room only; ends with the link.
                                        if !sender.send_datagram_async(id, &bytes).await {
                                            break;
                                        }
                                    }
                                })
                                .abort_handle(),
                            );
                            pair.to_browser = Some(queue);
                        }
                    }
                    Some(LocalRelayEvent::Notice(Notice::Unlinked { token })) => {
                        // The browser's stream ended: sign-out, revocation, or the tab left.
                        if let Some(pair) = pairs.remove(&token) {
                            if let Some(id) = pair.relay {
                                by_relay.remove(&id.0);
                            }
                            let _ = peer.unlink(token);
                            close_pair(pair);
                        }
                    }
                    Some(LocalRelayEvent::Datagram(frame)) => {
                        let Some((head, body)) = frame.split_first_chunk::<4>() else { continue };
                        let Some(pair) = by_relay.get(&u32::from_be_bytes(*head)).and_then(|token| pairs.get(token)) else { continue };
                        if body.is_empty() || body.len() > infraternal_protocol::MAX_BROWSER_PEER_DATAGRAM {
                            continue;
                        }
                        DATAGRAMS_TO_NODES.fetch_add(1, Ordering::Relaxed);
                        // Waits for leg-B room: the relay's own queues bound what waits here.
                        let _ = pair.agent.send_browser_datagram(pair.link, body.to_vec()).await;
                    }
                },
                datagram = from_nodes.recv() => {
                    let Some((token, bytes)) = datagram else { break };
                    if bytes.is_empty() {
                        if let Some(pair) = pairs.remove(&token) {
                            if let Some(id) = pair.relay {
                                by_relay.remove(&id.0);
                            }
                            let _ = peer.unlink(token);
                            close_pair(pair);
                        }
                        continue;
                    }
                    let Some(queue) = pairs.get(&token).and_then(|pair| pair.to_browser.as_ref()) else {
                        // Not linked yet: the browser has not reached the relay, nothing to carry.
                        continue;
                    };
                    // Never waits here: one browser that stops reading must not stall the
                    // others, new leases or teardown. A full (or ended) queue unlinks its pair.
                    if queue.try_send(bytes).is_ok() {
                        DATAGRAMS_TO_BROWSERS.fetch_add(1, Ordering::Relaxed);
                    } else if let Some(pair) = pairs.remove(&token) {
                        if let Some(id) = pair.relay {
                            by_relay.remove(&id.0);
                        }
                        eprintln!("Browser mesh link {} unlinked: its browser stopped reading", pair.link);
                        let _ = peer.unlink(token);
                        close_pair(pair);
                    }
                }
                () = async {
                    match next_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    // A lease nobody used: give the node's link up.
                    let now = tokio::time::Instant::now();
                    let expired: Vec<Token> = pairs
                        .iter()
                        .filter(|(_, pair)| pair.relay.is_none() && pair.deadline <= now)
                        .map(|(token, _)| *token)
                        .collect();
                    for token in expired {
                        if let Some(pair) = pairs.remove(&token) {
                            let _ = peer.unlink(token);
                            close_pair(pair);
                        }
                    }
                }
            }
        }
        for (_, pair) in pairs.drain() {
            close_pair(pair);
        }
        // Stopped for another reason (the relay closed): leave as an idle bridge does.
        retire(&registry, host, id, &mut commands, peer);
    }
}

/// Leave the registry after the bridge stopped for a reason other than being idle (its relay
/// place closed), under the registry lock as an idle bridge leaves. The command queue is closed
/// first, so no lease can hand this bridge another pair, then every pair already handed over
/// but not yet taken is ended: each holds a node link that would otherwise stay open until the
/// node gave it up. Only this bridge's own entry (`id`) is removed, and its relay place goes
/// before the lock does, so the next lease for `host` can attach a fresh bridge at once.
#[cfg(feature = "remote")]
fn retire(
    registry: &Bridges,
    host: [u8; 16],
    id: u64,
    commands: &mut tokio::sync::mpsc::Receiver<BridgeCommand>,
    peer: LocalRelayPeer,
) {
    let mut bridges = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    commands.close();
    while let Ok(command) = commands.try_recv() {
        if let BridgeCommand::Add {
            link,
            agent,
            holder,
            ..
        } = command
        {
            close_pair(Pair {
                link,
                agent,
                relay: None,
                to_browser: None,
                writer: None,
                holder,
                deadline: tokio::time::Instant::now(),
                reader: tokio::spawn(async {}).abort_handle(),
            });
        }
    }
    if bridges.get(&host).is_some_and(|bridge| bridge.id == id) {
        bridges.remove(&host);
    }
    drop(peer);
    drop(bridges);
}

/// Ask, for each pair in `checks`, whether the person's login rules still allow the account its
/// shell on `host` runs as (`account_verdict`, the server path's question), and send the token of
/// every pair answered "no" to `withdraw`. Runs in its own task so database reads never hold up
/// the bridge loop; a verdict that could not be read withdraws nothing.
#[cfg(feature = "remote")]
fn check_rules(
    ends: Arc<crate::node_sign_in::NodeEnds>,
    host: [u8; 16],
    checks: Vec<(Token, Holder)>,
    withdraw: tokio::sync::mpsc::Sender<Token>,
) {
    let host = uuid::Uuid::from_bytes(host);
    tokio::spawn(async move {
        for (token, holder) in checks {
            let verdict = ends
                .account_verdict(&holder.person, host, holder.session.into_bytes())
                .await;
            if verdict == Some(false) && withdraw.send(token).await.is_err() {
                break;
            }
        }
    });
}

/// End a pair on the node: stop reading its datagrams and close its link there.
#[cfg(feature = "remote")]
fn close_pair(pair: Pair) {
    pair.reader.abort();
    if let Some(writer) = &pair.writer {
        writer.abort();
    }
    pair.agent.forget_browser_link(pair.link);
    tokio::spawn(async move {
        let input = serde_json::to_vec(&json!({ "link": pair.link })).unwrap_or_default();
        let _ = tokio::time::timeout(
            NODE_CALL_TIME,
            pair.agent.call("browser_peer.close".into(), input),
        )
        .await;
        eprintln!(
            "Browser mesh link {} ended (datagrams to nodes {}, to browsers {})",
            pair.link,
            DATAGRAMS_TO_NODES.load(Ordering::Relaxed),
            DATAGRAMS_TO_BROWSERS.load(Ordering::Relaxed),
        );
    });
}

/// Upgrade an authenticated same-origin WebSocket to the ciphertext-only browser relay entrance.
async fn upgrade_relay(
    State(state): State<Arc<BrowserMeshState>>,
    headers: HeaderMap,
    client_addr: Option<axum::Extension<ClientAddress>>,
    connect: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    ws: WebSocketUpgrade,
) -> Response {
    if crate::update_activity::frozen() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .is_some_and(extension_origin)
    {
        return upgrade_extension_relay(state, resolve_source_ip(client_addr, connect), ws);
    }
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(&*state.auth.origin())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(token) = session_cookie(&headers).map(str::to_owned) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(now) = unix_seconds() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(initial_session) = state.auth.session(&token, now).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let user_id = initial_session.user_id;
    // D478 M2: during a move, no terminal path opens before the passkey for the new address.
    if !state.auth.may_open_app(&user_id).await {
        return StatusCode::FORBIDDEN.into_response();
    }

    // Subscribe to Auth's committed revocation bus BEFORE re-reading the session so a concurrent
    // logout, account removal, or rule change cannot race past admission.
    let mut auth_revocations = state.auth.revocation_events(&user_id);
    if state.auth.session(&token, now).await.is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let Some(stream_guard) = state.account_streams.try_acquire(&user_id) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };

    let source_ip = resolve_source_ip(client_addr, connect);
    let scope = BrowserAdmissionScope {
        account_id: derive_scope_id(ACCOUNT_SCOPE_DOMAIN, &user_id),
        session_id: derive_scope_id(SESSION_SCOPE_DOMAIN, &token),
    };

    ws.max_message_size(RELAY_WS_MAX_MESSAGE)
        .max_frame_size(RELAY_WS_MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            let _guard = stream_guard;
            let (revoked_tx, revoked_rx) = watch::channel(false);
            let watcher_auth = state.auth.clone();
            let watcher_token = token;
            let revocation_watcher = tokio::spawn(async move {
                while auth_revocations.changed().await.is_ok() {
                    let check_now = unix_seconds().unwrap_or(i64::MAX);
                    if watcher_auth
                        .session(&watcher_token, check_now)
                        .await
                        .is_err()
                    {
                        revoked_tx.send_replace(true);
                        break;
                    }
                }
            });

            let mut stream = WsByteStream::new(socket, PRE_AUTH_READ_BUDGET);
            let budget_lifted = stream.budget_lifted_flag();
            let result = state
                .relay
                .serve_browser(
                    &mut stream,
                    source_ip,
                    &state.verifier,
                    scope,
                    revoked_rx,
                    move || {
                        budget_lifted.store(true, Ordering::Release);
                    },
                )
                .await;
            revocation_watcher.abort();
            if result.is_err() {
                stream.close_policy("lease refused").await;
            }
        })
}

/// Upgrade a WebSocket from a browser extension, which carries no cookie and no header we could
/// check: the signed lease it sends first, and the connection secret it reveals, are its only
/// credentials, as `StreamAcceptor::serve_browser` already enforces for every stream.
///
/// The stream is admitted only by [`admit_extension_stream`], which finishes every check
/// (including the durable one of the approving web session) before the peer hears it was
/// admitted. From then on [`watch_extension_relay`] ends the stream when the profile is
/// removed, its web session ends or is locked, the account may no longer open the app, or the
/// revocation events stop arriving.
fn upgrade_extension_relay(
    state: Arc<BrowserMeshState>,
    source_ip: IpAddr,
    ws: WebSocketUpgrade,
) -> Response {
    ws.max_message_size(RELAY_WS_MAX_MESSAGE)
        .max_frame_size(RELAY_WS_MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            let (revoked_tx, revoked_rx) = watch::channel(false);
            let mut admitted = None;
            let mut stream = WsByteStream::new(socket, PRE_AUTH_READ_BUDGET);
            let budget_lifted = stream.budget_lifted_flag();
            let slot = &mut admitted;
            let auth = &state.auth;
            let account_streams = &state.account_streams;
            let result = state
                .relay
                .serve_browser_admitting(
                    &mut stream,
                    source_ip,
                    &state.verifier,
                    move |scope| async move {
                        let Some(stream) =
                            admit_extension_stream(auth, account_streams, scope).await
                        else {
                            return false;
                        };
                        let watcher = tokio::spawn(watch_extension_relay(
                            auth.clone(),
                            stream.relay,
                            stream.events,
                            revoked_tx,
                        ));
                        *slot = Some((stream.guard, watcher));
                        true
                    },
                    revoked_rx,
                    move || {
                        budget_lifted.store(true, Ordering::Release);
                    },
                )
                .await;
            if let Some((guard, watcher)) = admitted {
                watcher.abort();
                drop(guard);
            }
            if result.is_err() {
                stream.close_policy("lease refused").await;
            }
        })
}

/// What an admitted extension stream keeps: its place under the account's stream cap, and what
/// its revocation watcher watches.
struct ExtensionStream {
    /// The account's stream slot, held for the stream's life.
    guard: AccountStreamGuard,
    /// The live profile the lease names, with its removal signal.
    relay: crate::auth::ExtensionRelay,
    /// The account's revocation events, subscribed before the liveness check.
    events: crate::auth::AccountSubscription,
}

/// Decide whether a verified extension lease's `scope` may open a stream. `None` refuses it.
///
/// The order is what makes the answer safe to act on at once: the profile (and its removal
/// signal) and the account's revocation events are both subscribed before the durable check
/// that the approving web session is still live and unlocked and that the account may open the
/// app ([`Auth::extension_relay_live`]). The in-memory profile alone is not enough: a session
/// deleted or locked elsewhere (a person removed, recovery, a move) leaves it in place. The
/// account's stream slot is taken last, so a refused lease never holds one.
async fn admit_extension_stream(
    auth: &Auth,
    account_streams: &Arc<AccountStreamLimiter>,
    scope: BrowserAdmissionScope,
) -> Option<ExtensionStream> {
    let relay = auth.extension_relay(scope.session_id)?;
    if derive_scope_id(ACCOUNT_SCOPE_DOMAIN, &relay.user) != scope.account_id {
        return None;
    }
    let events = auth.revocation_events(&relay.user);
    if !auth.extension_relay_live(&relay).await {
        return None;
    }
    let guard = account_streams.try_acquire(&relay.user)?;
    Some(ExtensionStream {
        guard,
        relay,
        events,
    })
}

/// Watch an admitted extension stream and flip `revoked` once it may not go on.
///
/// Admission already proved the stream live, so this waits for a change first: the profile's
/// removal or an account revocation event, then re-checks with [`Auth::extension_relay_live`].
/// It fails closed: when the revocation events end (their source is gone, so a revocation
/// could no longer be heard) it revokes the stream rather than leave it unwatched.
async fn watch_extension_relay(
    auth: Auth,
    mut relay: crate::auth::ExtensionRelay,
    mut events: crate::auth::AccountSubscription,
    revoked: watch::Sender<bool>,
) {
    loop {
        tokio::select! {
            // Never sent on: it returns only when the profile is removed, and the check
            // below then fails.
            _ = relay.ended.changed() => {}
            changed = events.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
        if !auth.extension_relay_live(&relay).await {
            break;
        }
    }
    revoked.send_replace(true);
}

/// Resolve the verified client IP address from [`ClientAddress`] or listener [`ConnectInfo`].
fn resolve_source_ip(
    client_addr: Option<axum::Extension<ClientAddress>>,
    connect: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
) -> IpAddr {
    client_addr
        .map(|axum::Extension(addr)| addr.0)
        .or_else(|| connect.map(|axum::Extension(info)| info.0.ip()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// Decode a base64-encoded 32-byte key from a lease request.
fn decode_key32(encoded: &str) -> Result<[u8; 32], ()> {
    let bytes = BASE64.decode(encoded.trim()).map_err(|_| ())?;
    bytes.try_into().map_err(|_| ())
}

/// Current Unix wall-clock timestamp in seconds.
fn unix_seconds() -> Result<i64, ()> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs();
    i64::try_from(secs).map_err(|_| ())
}

/// Adapter presenting an axum [`WebSocket`] as a byte stream (`AsyncRead + AsyncWrite`) with a
/// strict pre-authentication read byte cap.
struct WsByteStream {
    socket: WebSocket,
    read_buf: BytesMut,
    read_eof: bool,
    pre_auth_budget: usize,
    pre_auth_read: AtomicUsize,
    budget_lifted: Arc<AtomicBool>,
    write_buf: Vec<u8>,
}

impl WsByteStream {
    /// Wrap `socket` with an enforced pre-authentication read cap of `pre_auth_budget` bytes.
    fn new(socket: WebSocket, pre_auth_budget: usize) -> Self {
        Self {
            socket,
            read_buf: BytesMut::new(),
            read_eof: false,
            pre_auth_budget,
            pre_auth_read: AtomicUsize::new(0),
            budget_lifted: Arc::new(AtomicBool::new(false)),
            write_buf: Vec::new(),
        }
    }

    /// Return the flag flipped to `true` once the relay admits the browser peer.
    fn budget_lifted_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.budget_lifted)
    }

    /// Send a WebSocket Policy Violation (`1008`) close frame and flush the socket.
    async fn close_policy(&mut self, reason: &'static str) {
        let _ = self
            .socket
            .send(Message::Close(Some(CloseFrame {
                code: 1008,
                reason: reason.into(),
            })))
            .await;
    }
}

impl AsyncRead for WsByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf.split_to(take));
            return Poll::Ready(Ok(()));
        }
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Pin::new(&mut self.socket).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None | Some(Ok(Message::Close(_)) | Err(_))) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Binary(bytes)))) => {
                    if !self.budget_lifted.load(Ordering::Acquire) {
                        let used = self
                            .pre_auth_read
                            .fetch_add(bytes.len(), Ordering::Relaxed)
                            .saturating_add(bytes.len());
                        if used > self.pre_auth_budget {
                            self.read_eof = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "pre-auth read budget exceeded",
                            )));
                        }
                    }
                    if bytes.is_empty() {
                        continue;
                    }
                    let take = buf.remaining().min(bytes.len());
                    buf.put_slice(&bytes[..take]);
                    if take < bytes.len() {
                        self.read_buf.extend_from_slice(&bytes[take..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
                Poll::Ready(Some(Ok(Message::Text(_)))) => {
                    self.read_eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected text frame on binary relay carrier",
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for WsByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            match Pin::new(&mut self.socket).poll_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                Poll::Ready(Ok(())) => {
                    let payload = Bytes::from(std::mem::take(&mut self.write_buf));
                    Pin::new(&mut self.socket)
                        .start_send(Message::Binary(payload))
                        .map_err(io::Error::other)?;
                }
            }
        }
        Pin::new(&mut self.socket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

/// Unit tests for embedded-host refusal, fail-closed lease gating, update freeze, real `Auth::logout`
/// live revocation, and account/session-bound relay admission (#580).
/// The lease's device step after the server stopped relaying terminals (#893).
#[cfg(all(test, feature = "remote", feature = "mesh"))]
#[path = "browser_mesh_lease_tests.rs"]
mod lease_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use futures_util::{SinkExt as _, StreamExt as _};
    use infraternal_plugin_relay::{
        browser_lease::{
            HANDSHAKE_ADMITTED, HANDSHAKE_LEASE, proof_commitment, random_connection_secret,
        },
        wire::{HostId, LinkId, Notice, Request as RelayRequest, Token},
    };
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::{
        Message as ClientMessage, client::IntoClientRequest, protocol::frame::coding::CloseCode,
    };
    use tower::ServiceExt as _;

    /// Create an authenticated [`Auth`] fixture and one valid session token/cookie for route tests.
    async fn test_auth_and_session() -> (Auth, String, String, String) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let auth = Auth::new(pool.clone(), "test.example", "https://test.example")
            .await
            .unwrap();
        let now = unix_seconds().unwrap();
        let user_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO users(id,name,owner,recovery_hash,username,display_name) \
             VALUES (?,?,1,'fixture-recovery-verifier','owner','owner')",
        )
        .bind(&user_id)
        .bind("owner")
        .execute(&pool)
        .await
        .unwrap();
        let token = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG".to_owned();
        let digest = Sha256::digest(token.as_bytes());
        let hash = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
        sqlx::query(
            "INSERT INTO sessions(token_hash,user_id,device,expires,fresh) \
             VALUES (?,?,'browser',?,?)",
        )
        .bind(&hash)
        .bind(&user_id)
        .bind(now + 3600)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        let cookie = format!("__Host-infraternal={token}");
        (auth, user_id, token, cookie)
    }

    /// Serializes the lease tests that depend on the process-wide update freeze flag.
    ///
    /// `update_activity::freeze` is one global atomic. The freeze test sets it, so a lease test
    /// that runs at the same time on another test thread would get `503` instead of the status
    /// it checks. Each test that reads or writes the flag holds this lock for its whole body.
    static FREEZE_FLAG: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Verify `POST /v1/mesh/browser-lease` refuses the server's own embedded host with `403` and
    /// fails closed with `503` for remote hosts until J1527 is joined.
    #[tokio::test]
    async fn lease_endpoint_refuses_embedded_host_and_fails_closed_for_remote_hosts() {
        let _freeze = FREEZE_FLAG.lock().await;
        let (auth, _user_id, _token, cookie) = test_auth_and_session().await;
        let embedded_host = uuid::Uuid::new_v4();
        let state = Arc::new(BrowserMeshState::new(auth, Some(embedded_host)).unwrap());
        let app = router_with_state(state);

        let embedded_body = serde_json::to_vec(&json!({
            "wg_public_key": BASE64.encode([1_u8; 32]),
            "proof_commitment": BASE64.encode([2_u8; 32]),
            "target_host_id": embedded_host,
        }))
        .unwrap();
        let remote_body = serde_json::to_vec(&json!({
            "wg_public_key": BASE64.encode([1_u8; 32]),
            "proof_commitment": BASE64.encode([2_u8; 32]),
            "target_host_id": uuid::Uuid::new_v4(),
        }))
        .unwrap();

        // Missing Origin -> 403 Forbidden.
        let no_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(BROWSER_LEASE_PATH)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(remote_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_origin.status(), StatusCode::FORBIDDEN);

        // Missing session cookie -> 401 Unauthorized.
        let no_cookie = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(BROWSER_LEASE_PATH)
                    .header(header::ORIGIN, "https://test.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(remote_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_cookie.status(), StatusCode::UNAUTHORIZED);

        // Embedded server host -> 403 Forbidden (keeps D432 fallback until D427 settles it).
        let embedded_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(BROWSER_LEASE_PATH)
                    .header(header::ORIGIN, "https://test.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(embedded_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(embedded_resp.status(), StatusCode::FORBIDDEN);

        // Remote host without the terminal checks wired (no enrolled hosts) -> 503 fail-closed.
        let remote_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(BROWSER_LEASE_PATH)
                    .header(header::ORIGIN, "https://test.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(remote_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(remote_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The server's own embedded host is refused on every route whatever spelling of its id a
    /// request uses (upper case, braces, a URN, no hyphens): the check compares parsed UUIDs,
    /// not strings.
    #[tokio::test]
    async fn every_route_refuses_the_embedded_host_in_any_spelling() {
        let _freeze = FREEZE_FLAG.lock().await;
        let (auth, user_id, token, cookie) = test_auth_and_session().await;
        let (key, id) = extension_profile(&auth, &user_id, &token);
        let embedded = uuid::Uuid::new_v4();
        let state = Arc::new(BrowserMeshState::new(auth.clone(), Some(embedded)).unwrap());
        let app = router_with_state(state);
        let origin = "https://test.example";
        let spellings = [
            embedded.hyphenated().to_string().to_uppercase(),
            embedded.braced().to_string(),
            embedded.urn().to_string(),
            embedded.simple().to_string(),
        ];
        for spelling in &spellings {
            assert_eq!(uuid::Uuid::parse_str(spelling).unwrap(), embedded);
            let lease = json!({
                "wg_public_key": BASE64.encode([1_u8; 32]),
                "proof_commitment": BASE64.encode([2_u8; 32]),
                "target_host_id": spelling,
            })
            .to_string();
            let cookie_lease = Request::builder()
                .method("POST")
                .uri(BROWSER_LEASE_PATH)
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(lease.clone()))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(cookie_lease).await.unwrap().status(),
                StatusCode::FORBIDDEN,
                "cookie lease {spelling}"
            );
            // The query is not percent-decoded, so only spellings a URL carries as they are.
            if spelling
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                let pin = Request::builder()
                    .uri(format!("{BROWSER_PIN_PATH}?host_id={spelling}"))
                    .header(header::ORIGIN, origin)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap();
                assert_eq!(
                    app.clone().oneshot(pin).await.unwrap().status(),
                    StatusCode::FORBIDDEN,
                    "pin {spelling}"
                );
            }
            // The extension's pin and lease, with a ticket minted for the embedded host.
            let ticket = auth.test_extension_terminal_ticket(
                &id,
                embedded,
                None,
                unix_seconds().unwrap() + 60,
            );
            let pin = json!({ "host_id": spelling }).to_string();
            let proof = crate::auth::test_extension_proof(&key, origin, "pin", &ticket, &pin);
            assert_eq!(
                app.clone()
                    .oneshot(extension_post(BROWSER_EXTENSION_PIN_PATH, &proof, &pin))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "extension pin {spelling}"
            );
            let proof = crate::auth::test_extension_proof(&key, origin, "lease", &ticket, &lease);
            assert_eq!(
                app.clone()
                    .oneshot(extension_post(BROWSER_LEASE_PATH, &proof, &lease))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "extension lease {spelling}"
            );
        }
    }

    /// During a move (D478 M2), the lease, the node pin and the relay entrance all refuse a
    /// signed-in person who has no passkey for the new address yet, and admit them once they do.
    #[tokio::test]
    async fn browser_mesh_waits_for_the_new_address_passkey_during_a_move() {
        const NEW: &str = "https://new.test.example";
        /// A host none of the fixture's routes know.
        const REMOTE: &str = "9a2f4c1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b";
        let _freeze = FREEZE_FLAG.lock().await;
        let (auth, user_id, _token, cookie) = test_auth_and_session().await;
        // A move in progress: the new address is primary, and this person has no passkey for it.
        auth.set_addresses(
            crate::auth::addresses::Addresses::moving("https://test.example", "test.example", NEW)
                .unwrap(),
        );
        let state = Arc::new(BrowserMeshState::new(auth.clone(), None).unwrap());
        let app = router_with_state(Arc::clone(&state));
        let lease = || {
            Request::builder()
                .method("POST")
                .uri(BROWSER_LEASE_PATH)
                .header(header::ORIGIN, NEW)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "wg_public_key": BASE64.encode([1_u8; 32]),
                        "proof_commitment": BASE64.encode([2_u8; 32]),
                        "target_host_id": REMOTE,
                    }))
                    .unwrap(),
                ))
                .unwrap()
        };
        let pin = || {
            Request::builder()
                .uri(format!("{BROWSER_PIN_PATH}?host_id={REMOTE}"))
                .header(header::ORIGIN, NEW)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mesh_app = router_with_state(Arc::clone(&state));
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                mesh_app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let relay = || {
            let cookie = cookie.clone();
            async move {
                let mut req = format!("ws://{addr}{BROWSER_RELAY_PATH}")
                    .into_client_request()
                    .unwrap();
                req.headers_mut()
                    .insert(header::ORIGIN, NEW.parse().unwrap());
                req.headers_mut()
                    .insert(header::COOKIE, cookie.parse().unwrap());
                tokio_tungstenite::connect_async(req).await
            }
        };

        let status = |response: Response| response.status();
        assert_eq!(
            status(app.clone().oneshot(lease()).await.unwrap()),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app.clone().oneshot(pin()).await.unwrap()),
            StatusCode::FORBIDDEN
        );
        let refused = relay().await.unwrap_err();
        assert!(format!("{refused}").contains("403"), "{refused}");

        // The passkey for the new address exists: every route goes on to its own checks.
        sqlx::query(
            "INSERT INTO passkeys(id,user_id,credential,prf_input) VALUES ('new',?,'{}','input')",
        )
        .bind(&user_id)
        .execute(auth.pool())
        .await
        .unwrap();
        assert_ne!(
            status(app.clone().oneshot(lease()).await.unwrap()),
            StatusCode::FORBIDDEN
        );
        assert_ne!(
            status(app.clone().oneshot(pin()).await.unwrap()),
            StatusCode::FORBIDDEN
        );
        assert!(relay().await.is_ok());
        server.abort();
    }

    /// Verify `POST /v1/mesh/browser-lease` refuses requests immediately during an update freeze.
    #[tokio::test]
    async fn lease_endpoint_refuses_requests_during_update_freeze() {
        let _freeze = FREEZE_FLAG.lock().await;
        let (auth, _user_id, _token, _cookie) = test_auth_and_session().await;
        let state = Arc::new(BrowserMeshState::new(auth, None).unwrap());
        let app = router_with_state(state);

        crate::update_activity::freeze(true);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(BROWSER_LEASE_PATH)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "wg_public_key": BASE64.encode([1_u8; 32]),
                            "proof_commitment": BASE64.encode([2_u8; 32]),
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        crate::update_activity::freeze(false);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Verify `GET /v1/mesh/browser-relay` requires auth, refuses unsigned/replayed/wrong-account
    /// leases with `1008`, forwards opaque ciphertext only, and terminates immediately on real
    /// `Auth::logout`.
    #[tokio::test]
    async fn relay_requires_auth_checks_account_and_terminates_on_real_sign_out() {
        let (auth, user_id, token, cookie) = test_auth_and_session().await;
        let state = Arc::new(BrowserMeshState::new(auth.clone(), None).unwrap());

        let secret = random_connection_secret().unwrap();
        let commitment = proof_commitment(&secret);
        let pair_token = [0x99_u8; 16];
        let node_host = HostId([0xaa_u8; 16]);
        let browser_peer = HostId([0xbb_u8; 16]);
        let account_scope_id = derive_scope_id(b"infraternal.browser.account.v1", &user_id);
        let session_scope_id = derive_scope_id(b"infraternal.browser.session.v1", &token);

        let (_, wrong_acct_lease) = state
            .issuer
            .issue(
                [0xde_u8; 16],
                session_scope_id,
                node_host,
                pair_token,
                browser_peer,
                [0x22_u8; 32],
                commitment,
                60,
            )
            .unwrap();

        let (_, signed_lease) = state
            .issuer
            .issue(
                account_scope_id,
                session_scope_id,
                node_host,
                pair_token,
                browser_peer,
                [0x22_u8; 32],
                commitment,
                60,
            )
            .unwrap();

        let mut node_peer = state.relay.attach_local_peer(node_host).unwrap();
        assert!(node_peer.link(Token(pair_token)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_state(Arc::clone(&state));
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let connect_ws = || {
            let cookie = cookie.clone();
            async move {
                let mut req = format!("ws://{addr}{BROWSER_RELAY_PATH}")
                    .into_client_request()
                    .unwrap();
                req.headers_mut()
                    .insert(header::ORIGIN, "https://test.example".parse().unwrap());
                req.headers_mut()
                    .insert(header::COOKIE, cookie.parse().unwrap());
                tokio_tungstenite::connect_async(req).await.unwrap().0
            }
        };

        // 0. Unauthenticated upgrade is refused with HTTP 401 before WebSocket admission.
        {
            let mut req = format!("ws://{addr}{BROWSER_RELAY_PATH}")
                .into_client_request()
                .unwrap();
            req.headers_mut()
                .insert(header::ORIGIN, "https://test.example".parse().unwrap());
            let err = tokio_tungstenite::connect_async(req).await.unwrap_err();
            assert!(format!("{err}").contains("401"));
        }

        // 1. Lease signed for a different account than the cookie user -> close 1008.
        {
            let mut ws = connect_ws().await;
            let mut resp = Vec::with_capacity(3 + wrong_acct_lease.len() + secret.len());
            resp.push(HANDSHAKE_LEASE);
            resp.extend_from_slice(&u16::try_from(wrong_acct_lease.len()).unwrap().to_be_bytes());
            resp.extend_from_slice(&wrong_acct_lease);
            resp.extend_from_slice(&secret);
            ws.send(ClientMessage::Binary(resp.into())).await.unwrap();
            let ClientMessage::Close(Some(frame)) = ws.next().await.unwrap().unwrap() else {
                panic!("expected close 1008 for mismatched account lease");
            };
            assert_eq!(frame.code, CloseCode::Policy);
        }

        // 2. Valid lease -> admitted, forwards opaque ciphertext, then real Auth::logout closes it.
        {
            let mut ws = connect_ws().await;
            let mut resp = Vec::with_capacity(3 + signed_lease.len() + secret.len());
            resp.push(HANDSHAKE_LEASE);
            resp.extend_from_slice(&u16::try_from(signed_lease.len()).unwrap().to_be_bytes());
            resp.extend_from_slice(&signed_lease);
            resp.extend_from_slice(&secret);
            ws.send(ClientMessage::Binary(resp.into())).await.unwrap();
            let ClientMessage::Binary(admitted) = ws.next().await.unwrap().unwrap() else {
                panic!("expected admitted ack");
            };
            assert_eq!(admitted.as_ref(), &[HANDSHAKE_ADMITTED]);

            let link_bytes = RelayRequest::Link(Token(pair_token)).encode();
            let mut link_frame = vec![0_u8, 0, 17];
            link_frame.extend_from_slice(&link_bytes);
            ws.send(ClientMessage::Binary(link_frame.into()))
                .await
                .unwrap();

            let ClientMessage::Binary(linked_msg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected Linked notice");
            };
            let link_id = u32::from_be_bytes(linked_msg[20..24].try_into().unwrap());
            assert!(matches!(
                node_peer.recv_notice().await,
                Some(Notice::Linked { id, .. }) if id.0 == link_id
            ));

            // Forward opaque ciphertext unchanged.
            let opaque_ciphertext = b"opaque-wireguard-ciphertext-bytes";
            let total = 4 + opaque_ciphertext.len();
            let mut dg_frame = Vec::with_capacity(3 + total);
            dg_frame.push(1);
            dg_frame.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
            dg_frame.extend_from_slice(&link_id.to_be_bytes());
            dg_frame.extend_from_slice(opaque_ciphertext);
            ws.send(ClientMessage::Binary(dg_frame.into()))
                .await
                .unwrap();
            let forwarded = node_peer.recv_datagram().await.unwrap();
            assert_eq!(&forwarded[4..], opaque_ciphertext);

            // Real production Auth::logout revokes the session and terminates the live stream.
            auth.logout(&token).await.unwrap();
            let next = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
                .await
                .expect("real Auth::logout must close live relay stream promptly");
            assert!(matches!(
                next,
                None | Some(Ok(ClientMessage::Close(_)) | Err(_))
            ));
        }

        server.abort();
    }

    /// The extension's origin in these tests.
    const EXTENSION: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";

    /// A linked browser profile for the fixture's cookie session: its key and id.
    fn extension_profile(
        auth: &Auth,
        user_id: &str,
        token: &str,
    ) -> (infraternal_sig::SecretKey, String) {
        let key = infraternal_sig::SecretKey::generate().unwrap();
        let id = auth.test_link_extension_profile(
            user_id,
            token,
            &key.public_key().to_bytes(),
            unix_seconds().unwrap() + 3600,
        );
        (key, id)
    }

    /// A request from the extension's worker: its Origin, the ticket and proof, and no cookie.
    fn extension_post(path: &str, proof: &HeaderMap, body: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::ORIGIN, EXTENSION)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        request.headers_mut().extend(proof.clone());
        request
    }

    /// The extension's lease is authenticated by its ticket and proof instead of the cookie:
    /// a body naming another host is refused without spending the ticket, the pin leaves the
    /// ticket, the lease spends it before the remaining checks (here the missing terminal checks
    /// answer 503), and a second lease with it is refused. A request carrying a proof never
    /// falls back to the cookie; one carrying only a cookie still gets the cookie checks.
    #[tokio::test]
    async fn extension_lease_spends_its_ticket_once_and_never_falls_back_to_the_cookie() {
        let _freeze = FREEZE_FLAG.lock().await;
        let (auth, user_id, token, cookie) = test_auth_and_session().await;
        let (key, id) = extension_profile(&auth, &user_id, &token);
        let state = Arc::new(BrowserMeshState::new(auth.clone(), None).unwrap());
        let app = router_with_state(state);
        let (host, other_host) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let ticket =
            auth.test_extension_terminal_ticket(&id, host, None, unix_seconds().unwrap() + 60);
        let origin = "https://test.example";
        let lease_body = |host: uuid::Uuid| {
            json!({
                "wg_public_key": BASE64.encode([1_u8; 32]),
                "proof_commitment": BASE64.encode([2_u8; 32]),
                "target_host_id": host,
            })
            .to_string()
        };
        let lease = |body: &str, action: &str| {
            let proof = crate::auth::test_extension_proof(&key, origin, action, &ticket, body);
            extension_post(BROWSER_LEASE_PATH, &proof, body)
        };
        let status = |response: Response| response.status();

        let elsewhere = lease_body(other_host);
        assert_eq!(
            status(
                app.clone()
                    .oneshot(lease(&elsewhere, "lease"))
                    .await
                    .unwrap()
            ),
            StatusCode::FORBIDDEN,
            "a ticket for one host leased another"
        );
        let body = lease_body(host);
        assert_eq!(
            status(app.clone().oneshot(lease(&body, "pin")).await.unwrap()),
            StatusCode::UNAUTHORIZED,
            "a proof for the pin leased"
        );

        let pin = json!({ "host_id": host }).to_string();
        let pin_proof = crate::auth::test_extension_proof(&key, origin, "pin", &ticket, &pin);
        for _ in 0..2 {
            assert_eq!(
                status(
                    app.clone()
                        .oneshot(extension_post(BROWSER_EXTENSION_PIN_PATH, &pin_proof, &pin))
                        .await
                        .unwrap()
                ),
                StatusCode::SERVICE_UNAVAILABLE,
                "the verified pin reaches the node lookup, which this fixture does not have"
            );
        }
        let pin_elsewhere = json!({ "host_id": other_host }).to_string();
        let proof = crate::auth::test_extension_proof(&key, origin, "pin", &ticket, &pin_elsewhere);
        assert_eq!(
            status(
                app.clone()
                    .oneshot(extension_post(
                        BROWSER_EXTENSION_PIN_PATH,
                        &proof,
                        &pin_elsewhere
                    ))
                    .await
                    .unwrap()
            ),
            StatusCode::FORBIDDEN
        );
        let cookie_only = Request::builder()
            .method("POST")
            .uri(BROWSER_EXTENSION_PIN_PATH)
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &cookie)
            .body(Body::from(pin.clone()))
            .unwrap();
        assert_eq!(
            status(app.clone().oneshot(cookie_only).await.unwrap()),
            StatusCode::UNAUTHORIZED,
            "the extension pin took a cookie instead of a proof"
        );

        assert_eq!(
            status(app.clone().oneshot(lease(&body, "lease")).await.unwrap()),
            StatusCode::SERVICE_UNAVAILABLE,
            "the verified lease reaches the terminal checks, which this fixture does not have"
        );
        assert_eq!(
            status(app.clone().oneshot(lease(&body, "lease")).await.unwrap()),
            StatusCode::UNAUTHORIZED,
            "a ticket leased twice"
        );

        // A proof header with the product's Origin and a live cookie is still the extension
        // path: the spent ticket refuses it, the cookie does not rescue it.
        let mut with_cookie = lease(&body, "lease");
        with_cookie
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        with_cookie
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        assert_eq!(
            status(app.clone().oneshot(with_cookie).await.unwrap()),
            StatusCode::UNAUTHORIZED
        );
        let mut proof_only = lease(&body, "lease");
        proof_only.headers_mut().remove(header::AUTHORIZATION);
        proof_only
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        proof_only
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        assert_eq!(
            status(app.clone().oneshot(proof_only).await.unwrap()),
            StatusCode::UNAUTHORIZED
        );

        // A cookie with the extension's Origin and no proof gets the cookie checks: refused.
        let cookie_lease = Request::builder()
            .method("POST")
            .uri(BROWSER_LEASE_PATH)
            .header(header::ORIGIN, EXTENSION)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &cookie)
            .body(Body::from(body))
            .unwrap();
        assert_eq!(
            status(app.oneshot(cookie_lease).await.unwrap()),
            StatusCode::FORBIDDEN
        );
    }

    /// The lease and pin routes cap their bodies and are never cached: a body past
    /// [`MAX_BODY_BYTES`] is `413` on both lease paths and the extension pin, every answer
    /// carries `Cache-Control: no-store`, and an extension request whose ticket or proof header
    /// is missing or malformed is refused before its body is read (`401`, not `413`). The
    /// largest valid lease body fits well inside the cap.
    #[tokio::test]
    async fn lease_and_pin_routes_cap_their_bodies_and_are_never_cached() {
        let _freeze = FREEZE_FLAG.lock().await;
        let (auth, user_id, token, cookie) = test_auth_and_session().await;
        let (key, id) = extension_profile(&auth, &user_id, &token);
        let state = Arc::new(BrowserMeshState::new(auth.clone(), None).unwrap());
        let app = router_with_state(state);
        let host = uuid::Uuid::new_v4();
        let ticket =
            auth.test_extension_terminal_ticket(&id, host, None, unix_seconds().unwrap() + 60);
        let origin = "https://test.example";

        // The largest valid body: a lease that reattaches a session.
        let largest = json!({
            "wg_public_key": BASE64.encode([0xff_u8; 32]),
            "proof_commitment": BASE64.encode([0xff_u8; 32]),
            "target_host_id": uuid::Uuid::new_v4(),
            "session_id": uuid::Uuid::new_v4(),
        })
        .to_string();
        assert!(
            largest.len() * 4 < MAX_BODY_BYTES,
            "{} bytes",
            largest.len()
        );

        let oversized = format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_BODY_BYTES));
        let no_store = |response: &Response| {
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok())
                == Some("no-store")
        };
        let cookie_post = |path: &str, body: &str| {
            Request::builder()
                .method("POST")
                .uri(path)
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(body.to_owned()))
                .unwrap()
        };
        let proof = crate::auth::test_extension_proof(&key, origin, "lease", &ticket, &oversized);
        for (name, request) in [
            ("cookie lease", cookie_post(BROWSER_LEASE_PATH, &oversized)),
            (
                "extension lease",
                extension_post(BROWSER_LEASE_PATH, &proof, &oversized),
            ),
            (
                "extension pin",
                extension_post(BROWSER_EXTENSION_PIN_PATH, &proof, &oversized),
            ),
        ] {
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{name}");
            assert!(no_store(&response), "{name}");
        }

        // A malformed proof is refused before the oversized body is read.
        let mut malformed = proof.clone();
        malformed.insert("x-infraternal-proof", "not-a-proof".parse().unwrap());
        let mut no_ticket = proof.clone();
        no_ticket.remove(header::AUTHORIZATION);
        for (name, headers) in [("malformed proof", malformed), ("no ticket", no_ticket)] {
            for path in [BROWSER_LEASE_PATH, BROWSER_EXTENSION_PIN_PATH] {
                let response = app
                    .clone()
                    .oneshot(extension_post(path, &headers, &oversized))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{name} {path}");
                assert!(no_store(&response), "{name} {path}");
            }
        }

        // Answers that get past the cap are not cached either.
        let response = app
            .clone()
            .oneshot(cookie_post(BROWSER_LEASE_PATH, &largest))
            .await
            .unwrap();
        assert_ne!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(no_store(&response));
        let pin = Request::builder()
            .uri(format!("{BROWSER_PIN_PATH}?host_id={host}"))
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(pin).await.unwrap();
        assert!(no_store(&response));
    }

    /// Open the relay from the extension's Origin and send `lease`; `Ok` with the socket once
    /// admitted, `Err` with the close code when the relay refuses it.
    async fn extension_relay(
        addr: SocketAddr,
        cookie: Option<&str>,
        lease: &[u8],
        secret: &[u8],
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        CloseCode,
    > {
        let mut req = format!("ws://{addr}{BROWSER_RELAY_PATH}")
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert(header::ORIGIN, EXTENSION.parse().unwrap());
        if let Some(cookie) = cookie {
            req.headers_mut()
                .insert(header::COOKIE, cookie.parse().unwrap());
        }
        let mut ws = tokio_tungstenite::connect_async(req).await.unwrap().0;
        let mut hello = vec![HANDSHAKE_LEASE];
        hello.extend_from_slice(&u16::try_from(lease.len()).unwrap().to_be_bytes());
        hello.extend_from_slice(lease);
        hello.extend_from_slice(secret);
        ws.send(ClientMessage::Binary(hello.into())).await.unwrap();
        match ws.next().await.unwrap().unwrap() {
            ClientMessage::Binary(admitted) => {
                assert_eq!(admitted.as_ref(), &[HANDSHAKE_ADMITTED]);
                Ok(ws)
            }
            ClientMessage::Close(Some(frame)) => Err(frame.code),
            other => panic!("unexpected relay answer {other:?}"),
        }
    }

    /// From an extension Origin the relay admits only a lease whose scope is a live profile's
    /// (never the cookie's, whatever cookie comes along), and the stream ends when the profile
    /// is disconnected or its approving web session signs out.
    #[tokio::test]
    async fn extension_relay_admits_only_live_profile_leases_and_ends_with_the_profile() {
        let _freeze = FREEZE_FLAG.lock().await;
        let (auth, user_id, token, cookie) = test_auth_and_session().await;
        let state = Arc::new(BrowserMeshState::new(auth.clone(), None).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_state(Arc::clone(&state));
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let account = derive_scope_id(ACCOUNT_SCOPE_DOMAIN, &user_id);
        let node_host = HostId([0xac_u8; 16]);
        let mut node_peer = state.relay.attach_local_peer(node_host).unwrap();
        let issue = |session_scope: [u8; 16], pair_token: [u8; 16]| {
            let secret = random_connection_secret().unwrap();
            let (_, lease) = state
                .issuer
                .issue(
                    account,
                    session_scope,
                    node_host,
                    pair_token,
                    HostId(rand::random()),
                    [0x22_u8; 32],
                    proof_commitment(&secret),
                    60,
                )
                .unwrap();
            (lease, secret)
        };

        // A cookie lease, even with the live cookie, and an unknown profile's lease: refused.
        let (lease, secret) = issue(derive_scope_id(SESSION_SCOPE_DOMAIN, &token), [1; 16]);
        assert_eq!(
            extension_relay(addr, Some(&cookie), &lease, &secret)
                .await
                .err(),
            Some(CloseCode::Policy),
            "an extension Origin was admitted on a cookie lease"
        );
        let (lease, secret) = issue(crate::auth::extension_profile_scope("unknown"), [2; 16]);
        assert_eq!(
            extension_relay(addr, None, &lease, &secret).await.err(),
            Some(CloseCode::Policy)
        );
        // A profile's lease under another account's scope: refused.
        let (_, id) = extension_profile(&auth, &user_id, &token);
        let secret = random_connection_secret().unwrap();
        let (_, lease) = state
            .issuer
            .issue(
                derive_scope_id(ACCOUNT_SCOPE_DOMAIN, "someone-else"),
                crate::auth::extension_profile_scope(&id),
                node_host,
                [3; 16],
                HostId([0xbd; 16]),
                [0x22_u8; 32],
                proof_commitment(&secret),
                60,
            )
            .unwrap();
        assert_eq!(
            extension_relay(addr, None, &lease, &secret).await.err(),
            Some(CloseCode::Policy)
        );

        // A live profile's lease: admitted and carried; disconnecting the profile ends it.
        let admission = crate::runtime::test_auth_admission_router(auth.clone());
        for (pair_token, removal) in [([4; 16], "disconnect"), ([5; 16], "sign-out")] {
            let (_, id) = extension_profile(&auth, &user_id, &token);
            assert!(node_peer.link(Token(pair_token)));
            let (lease, secret) = issue(crate::auth::extension_profile_scope(&id), pair_token);
            let mut ws = extension_relay(addr, None, &lease, &secret)
                .await
                .expect(removal);
            let mut link_frame = vec![0_u8, 0, 17];
            link_frame.extend_from_slice(&RelayRequest::Link(Token(pair_token)).encode());
            ws.send(ClientMessage::Binary(link_frame.into()))
                .await
                .unwrap();
            let ClientMessage::Binary(_) = ws.next().await.unwrap().unwrap() else {
                panic!("expected Linked notice");
            };
            // The node also hears the earlier iteration's pairs end; wait for this pair's link.
            loop {
                match node_peer.recv_notice().await {
                    Some(Notice::Linked { token, .. }) if token == Token(pair_token) => break,
                    Some(_) => {}
                    None => panic!("the node's relay place closed"),
                }
            }

            if removal == "disconnect" {
                let mut revoke = Request::builder()
                    .method("POST")
                    .uri("/v1/mesh/browser-extension/revoke")
                    .header(header::ORIGIN, "https://test.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(json!({ "id": id }).to_string()))
                    .unwrap();
                revoke
                    .extensions_mut()
                    .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
                let response = admission.clone().oneshot(revoke).await.unwrap();
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
            } else {
                auth.logout(&token).await.unwrap();
            }
            let next = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
                .await
                .expect("removing the profile must close its live relay promptly");
            assert!(
                matches!(next, None | Some(Ok(ClientMessage::Close(_)) | Err(_))),
                "{removal}"
            );
            // Its lease no longer admits a new stream.
            assert!(node_peer.link(Token([pair_token[0] + 10; 16])));
            let (lease, secret) = issue(
                crate::auth::extension_profile_scope(&id),
                [pair_token[0] + 10; 16],
            );
            assert_eq!(
                extension_relay(addr, None, &lease, &secret).await.err(),
                Some(CloseCode::Policy),
                "{removal}"
            );
        }
        server.abort();
    }

    /// A profile still in memory does not admit a stream on its own: when its approving web
    /// session was deleted or locked, or a move waits for the new address's passkey, without
    /// the profile being revoked (as a person's removal, recovery or a move leave it), the
    /// lease is refused at admission and the browser never hears it was admitted.
    #[tokio::test]
    async fn extension_relay_refuses_at_admission_when_the_approving_session_is_not_live() {
        let _freeze = FREEZE_FLAG.lock().await;
        for case in ["session deleted", "session locked", "move active"] {
            let (auth, user_id, token, _cookie) = test_auth_and_session().await;
            let state = Arc::new(BrowserMeshState::new(auth.clone(), None).unwrap());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let app = router_with_state(Arc::clone(&state));
            let server = tokio::spawn(async move {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });
            let node_host = HostId([0xae_u8; 16]);
            let node_peer = state.relay.attach_local_peer(node_host).unwrap();
            let (_, id) = extension_profile(&auth, &user_id, &token);
            let pair_token = [7_u8; 16];
            assert!(node_peer.link(Token(pair_token)));
            let secret = random_connection_secret().unwrap();
            let (_, lease) = state
                .issuer
                .issue(
                    derive_scope_id(ACCOUNT_SCOPE_DOMAIN, &user_id),
                    crate::auth::extension_profile_scope(&id),
                    node_host,
                    pair_token,
                    HostId(rand::random()),
                    [0x22_u8; 32],
                    proof_commitment(&secret),
                    60,
                )
                .unwrap();
            let hash = crate::auth::hash(&token);
            match case {
                "session deleted" => {
                    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
                        .bind(&hash)
                        .execute(auth.pool())
                        .await
                        .unwrap();
                }
                "session locked" => {
                    sqlx::query("UPDATE sessions SET unlocked=0 WHERE token_hash=?")
                        .bind(&hash)
                        .execute(auth.pool())
                        .await
                        .unwrap();
                }
                _ => auth.set_addresses(
                    crate::auth::addresses::Addresses::moving(
                        "https://test.example",
                        "test.example",
                        "https://new.test.example",
                    )
                    .unwrap(),
                ),
            }
            assert!(
                auth.extension_relay(crate::auth::extension_profile_scope(&id))
                    .is_some(),
                "{case}: the fixture must leave the profile in memory"
            );
            assert_eq!(
                extension_relay(addr, None, &lease, &secret).await.err(),
                Some(CloseCode::Policy),
                "{case}: admitted before the session was checked"
            );
            server.abort();
        }
    }

    /// The watcher of an admitted extension stream fails closed: when the account's revocation
    /// events end, so a revocation could no longer be heard, it revokes the stream.
    #[tokio::test]
    async fn extension_relay_watcher_revokes_when_the_revocation_events_end() {
        let (auth, user_id, token, _cookie) = test_auth_and_session().await;
        let (_, id) = extension_profile(&auth, &user_id, &token);
        let relay = auth
            .extension_relay(crate::auth::extension_profile_scope(&id))
            .unwrap();
        let events = auth.revocation_events(&user_id);
        assert!(auth.extension_relay_live(&relay).await);
        events.close_source_for_test();
        let (revoked_tx, mut revoked_rx) = watch::channel(false);
        let watcher = tokio::spawn(watch_extension_relay(
            auth.clone(),
            relay,
            events,
            revoked_tx,
        ));
        let revoked = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            revoked_rx.wait_for(|revoked| *revoked),
        )
        .await
        .expect("the watcher must answer once its events end")
        .is_ok();
        assert!(revoked, "the watcher stopped without revoking the stream");
        watcher.await.unwrap();
    }

    /// An admitted stream outlives its lease (D416): the lease bounds admission only, so a
    /// terminal carried over the mesh is not cut when the grant that let it in ages out.
    #[tokio::test]
    async fn admitted_relay_stream_outlives_its_lease() {
        let (auth, user_id, token, cookie) = test_auth_and_session().await;
        let state = Arc::new(BrowserMeshState::new(auth, None).unwrap());
        let secret = random_connection_secret().unwrap();
        let pair_token = [0x51_u8; 16];
        let node_host = HostId([0xa1_u8; 16]);
        let (payload, lease) = state
            .issuer
            .issue(
                derive_scope_id(b"infraternal.browser.account.v1", &user_id),
                derive_scope_id(b"infraternal.browser.session.v1", &token),
                node_host,
                pair_token,
                HostId([0xb1_u8; 16]),
                [0x22_u8; 32],
                proof_commitment(&secret),
                2,
            )
            .unwrap();
        let mut node_peer = state.relay.attach_local_peer(node_host).unwrap();
        assert!(node_peer.link(Token(pair_token)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_state(Arc::clone(&state));
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let mut req = format!("ws://{addr}{BROWSER_RELAY_PATH}")
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert(header::ORIGIN, "https://test.example".parse().unwrap());
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        let mut ws = tokio_tungstenite::connect_async(req).await.unwrap().0;
        let mut hello = vec![HANDSHAKE_LEASE];
        hello.extend_from_slice(&u16::try_from(lease.len()).unwrap().to_be_bytes());
        hello.extend_from_slice(&lease);
        hello.extend_from_slice(&secret);
        ws.send(ClientMessage::Binary(hello.into())).await.unwrap();
        let ClientMessage::Binary(admitted) = ws.next().await.unwrap().unwrap() else {
            panic!("expected admitted ack");
        };
        assert_eq!(admitted.as_ref(), &[HANDSHAKE_ADMITTED]);
        let mut link_frame = vec![0_u8, 0, 17];
        link_frame.extend_from_slice(&RelayRequest::Link(Token(pair_token)).encode());
        ws.send(ClientMessage::Binary(link_frame.into()))
            .await
            .unwrap();
        let ClientMessage::Binary(linked) = ws.next().await.unwrap().unwrap() else {
            panic!("expected Linked notice");
        };
        let link_id = u32::from_be_bytes(linked[20..24].try_into().unwrap());
        assert!(matches!(
            node_peer.recv_notice().await,
            Some(Notice::Linked { .. })
        ));

        // Wait until the lease is past its expiry, then carry a datagram both ways.
        let now = unix_seconds().unwrap();
        let wait = u64::try_from(payload.expires_at - now + 1).unwrap_or(0);
        // sleep: the lease's expiry is wall-clock seconds the relay reads; nothing signals it
        tokio::time::sleep(
            std::time::Duration::from_secs(wait) + std::time::Duration::from_millis(200),
        )
        .await;
        let body = b"after-expiry";
        let mut frame = vec![1_u8];
        frame.extend_from_slice(&u16::try_from(4 + body.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&link_id.to_be_bytes());
        frame.extend_from_slice(body);
        ws.send(ClientMessage::Binary(frame.into())).await.unwrap();
        let forwarded =
            tokio::time::timeout(std::time::Duration::from_secs(2), node_peer.recv_datagram())
                .await
                .expect("an admitted stream must still carry datagrams after its lease expired")
                .unwrap();
        assert_eq!(&forwarded[4..], body);
        assert!(
            node_peer
                .send_datagram_async(LinkId(link_id), b"reply")
                .await
        );
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(reply, ClientMessage::Binary(bytes) if bytes.ends_with(b"reply")));
        server.abort();
    }

    /// A pair holder for bridge tests that do not check login rules.
    #[cfg(feature = "remote")]
    fn holder() -> Holder {
        Holder {
            person: uuid::Uuid::nil().to_string(),
            session: uuid::Uuid::nil(),
            revision: 0,
        }
    }

    /// Wait until `browser` hears that its pair linked.
    #[cfg(feature = "remote")]
    async fn linked(browser: &mut LocalRelayPeer) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if matches!(
                    browser.recv_notice().await,
                    Some(Notice::Linked { .. }) | None
                ) {
                    break;
                }
            }
        })
        .await
        .expect("the pair links");
    }

    /// One browser that stops reading its relay stream must not hold up the node's other mesh
    /// terminals: a live browser on the same node keeps receiving, the stalled one is unlinked,
    /// and a pair that ends afterwards is still torn down. Before per-pair queues the bridge
    /// waited inside its loop for the stalled browser's room and every pair froze.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn a_stalled_browser_is_unlinked_without_stalling_the_others() {
        let relay = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let registry = Bridges::default();
        let (local, _node_end) = tokio::net::UnixStream::pair().unwrap();
        let agent = crate::embedded::EmbeddedAgent::from_test_socket(local);
        let mut stalled = relay.attach_local_peer(HostId([2; 16])).unwrap();
        let mut live = relay.attach_local_peer(HostId([3; 16])).unwrap();
        let (stalled_tx, stalled_rx) = tokio::sync::mpsc::channel(8_192);
        let (live_tx, live_rx) = tokio::sync::mpsc::channel(64);
        {
            // As `add_pair` does: the registry holds the bridge, and pairs are handed over under
            // its lock.
            let mut bridges = registry.lock().unwrap();
            let bridge = NodeBridge::start(
                relay.attach_local_peer(HostId([1; 16])).unwrap(),
                Arc::clone(&registry),
                [1; 16],
                None,
            );
            assert!(bridge.add(Token([2; 16]), 2, agent.clone(), stalled_rx, holder()));
            assert!(bridge.add(Token([3; 16]), 3, agent.clone(), live_rx, holder()));
            bridges.insert([1; 16], bridge);
        }
        assert!(stalled.link(Token([2; 16])));
        assert!(live.link(Token([3; 16])));
        linked(&mut stalled).await;
        linked(&mut live).await;

        // The stalled browser never reads a datagram; send it far more than every queue holds.
        for _ in 0..4_096 {
            stalled_tx.try_send(vec![0xaa; 1_200]).unwrap();
        }
        for round in 0..32_u8 {
            live_tx.send(vec![round; 100]).await.unwrap();
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), live.recv_datagram())
                .await
                .expect("the live browser keeps receiving")
                .unwrap();
            assert_eq!(&got[4..], &[round; 100][..]);
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !matches!(
                stalled.recv_notice().await,
                Some(Notice::Unlinked { .. }) | None
            ) {}
        })
        .await
        .expect("the stalled browser is unlinked");
        tokio::time::timeout(std::time::Duration::from_secs(5), stalled_tx.closed())
            .await
            .expect("the stalled pair's node link is closed");

        // Teardown still runs: the live browser leaving ends its pair on the node.
        assert!(live.unlink(Token([3; 16])));
        tokio::time::timeout(std::time::Duration::from_secs(5), live_tx.closed())
            .await
            .expect("the live pair is torn down after it ends");
    }

    /// A bridge whose last pair ended stops: it leaves the registry and gives its host's place in
    /// the relay table back, so the next lease for that host starts a fresh one. Before, every
    /// node that ever had a mesh terminal kept a task and a relay place until the server stopped.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn an_idle_bridge_leaves_the_registry_and_the_relay() {
        let relay = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let registry = Bridges::default();
        let (local, _node_end) = tokio::net::UnixStream::pair().unwrap();
        let agent = crate::embedded::EmbeddedAgent::from_test_socket(local);
        let mut browser = relay.attach_local_peer(HostId([2; 16])).unwrap();
        let (node_tx, node_rx) = tokio::sync::mpsc::channel(8);
        {
            let mut bridges = registry.lock().unwrap();
            let bridge = NodeBridge::start(
                relay.attach_local_peer(HostId([1; 16])).unwrap(),
                Arc::clone(&registry),
                [1; 16],
                None,
            );
            assert!(bridge.add(Token([2; 16]), 2, agent, node_rx, holder()));
            bridges.insert([1; 16], bridge);
        }
        assert!(browser.link(Token([2; 16])));
        linked(&mut browser).await;
        assert!(registry.lock().unwrap().contains_key(&[1; 16]));

        // The pair ends (the browser leaves): the bridge carries nothing and stops.
        assert!(browser.unlink(Token([2; 16])));
        tokio::time::timeout(std::time::Duration::from_secs(5), node_tx.closed())
            .await
            .expect("the pair is torn down");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while registry.lock().unwrap().contains_key(&[1; 16]) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the idle bridge leaves the registry");
        assert!(
            relay.attach_local_peer(HostId([1; 16])).is_some(),
            "the host's relay place is free for a fresh bridge"
        );
    }

    /// A person who owns one host with two shells on record, running as "kayg" and "other",
    /// and whose login rules allow exactly those two named accounts.
    #[cfg(feature = "remote")]
    struct RuleFixture {
        pool: sqlx::SqlitePool,
        person: String,
        host: uuid::Uuid,
        /// The shell running as "kayg".
        kayg: uuid::Uuid,
        /// The shell running as "other".
        other: uuid::Uuid,
    }

    #[cfg(feature = "remote")]
    impl RuleFixture {
        /// Create the person, the host, both shells and the two rules.
        async fn new() -> Self {
            let (auth, person, _, _) = test_auth_and_session().await;
            let pool = auth.pool().clone();
            let host = uuid::Uuid::new_v4();
            sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES (?,?,'rootful',0,unixepoch())")
                .bind(host.as_bytes().as_slice())
                .bind(&person)
                .execute(&pool)
                .await
                .unwrap();
            let (kayg, other) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
            for (session, account) in [(kayg, "kayg"), (other, "other")] {
                sqlx::query("INSERT INTO node_shells(session,host,person,account,created_at) VALUES (?,?,?,?,unixepoch())")
                    .bind(session.as_bytes().as_slice())
                    .bind(host.as_bytes().as_slice())
                    .bind(&person)
                    .bind(account)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            sqlx::query("DELETE FROM login_rules WHERE subject=?")
                .bind(&person)
                .execute(&pool)
                .await
                .unwrap();
            for account in ["kayg", "other"] {
                sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, 'named', ?, NULL, unixepoch())")
                    .bind(&person)
                    .bind(account)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            Self {
                pool,
                person,
                host,
                kayg,
                other,
            }
        }

        /// Take the "kayg" account away from the person.
        async fn withdraw_kayg(&self) {
            sqlx::query("DELETE FROM login_rules WHERE subject=? AND account='kayg'")
                .bind(&self.person)
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    /// When the host's login rules change, a mesh terminal whose account the person may no
    /// longer use ends, as a server-path terminal does, while one whose account is still allowed
    /// keeps flowing (#580 Q4, owner 2026-12-09: "yup"). Before, a mesh terminal outlived every
    /// rule change until its tab closed.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn a_login_rule_change_ends_the_mesh_terminals_it_withdraws() {
        let fixture = RuleFixture::new().await;
        let (pool, person, host) = (fixture.pool.clone(), fixture.person.clone(), fixture.host);
        let (kayg, other) = (fixture.kayg, fixture.other);
        let ends = crate::node_sign_in::NodeEnds::on(pool.clone());
        let (revision, applied) = tokio::sync::watch::channel(0_i64);
        let relay = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let registry = Bridges::default();
        let (local, _node_end) = tokio::net::UnixStream::pair().unwrap();
        let agent = crate::embedded::EmbeddedAgent::from_test_socket(local);
        let mut withdrawn = relay.attach_local_peer(HostId([2; 16])).unwrap();
        let mut kept = relay.attach_local_peer(HostId([3; 16])).unwrap();
        let (withdrawn_tx, withdrawn_rx) = tokio::sync::mpsc::channel(8);
        let (kept_tx, kept_rx) = tokio::sync::mpsc::channel(8);
        {
            let mut bridges = registry.lock().unwrap();
            let bridge = NodeBridge::start(
                relay.attach_local_peer(HostId(host.into_bytes())).unwrap(),
                Arc::clone(&registry),
                host.into_bytes(),
                Some(RuleWatch { applied, ends }),
            );
            let holder = |session| Holder {
                person: person.clone(),
                session,
                revision: 0,
            };
            assert!(bridge.add(Token([2; 16]), 2, agent.clone(), withdrawn_rx, holder(kayg)));
            assert!(bridge.add(Token([3; 16]), 3, agent, kept_rx, holder(other)));
            bridges.insert(host.into_bytes(), bridge);
        }
        assert!(withdrawn.link(Token([2; 16])));
        assert!(kept.link(Token([3; 16])));
        linked(&mut withdrawn).await;
        linked(&mut kept).await;

        // The owner takes "kayg" away; the rule engine applies the new revision.
        fixture.withdraw_kayg().await;
        revision.send(1).unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), withdrawn_tx.closed())
            .await
            .expect("the withdrawn terminal ends on the node");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !matches!(
                withdrawn.recv_notice().await,
                Some(Notice::Unlinked { .. }) | None
            ) {}
        })
        .await
        .expect("the withdrawn terminal's browser is unlinked");
        // The terminal whose account is still allowed keeps flowing.
        kept_tx.send(b"still here".to_vec()).await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), kept.recv_datagram())
            .await
            .expect("the allowed terminal keeps flowing")
            .unwrap();
        assert_eq!(&got[4..], b"still here");
        assert!(!kept_tx.is_closed());
    }

    /// A rule revision applied while a lease was being issued (after its checks, before its pair
    /// reached the bridge) still ends that terminal: the pair carries the revision its lease saw,
    /// and the bridge checks it again when a newer one has been applied. Before, such a pair was
    /// checked only at the next revision, so it could live on under a withdrawn rule.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn a_rule_withdrawn_while_the_lease_was_issued_still_ends_the_terminal() {
        let fixture = RuleFixture::new().await;
        // The lease checked under revision 0; "kayg" is withdrawn and revision 1 applied before
        // the pair reaches a bridge that subscribed only after that.
        fixture.withdraw_kayg().await;
        let (revision, _) = tokio::sync::watch::channel(0_i64);
        revision.send_replace(1);
        let applied = revision.subscribe();
        let ends = crate::node_sign_in::NodeEnds::on(fixture.pool.clone());
        let relay = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let registry = Bridges::default();
        let (local, _node_end) = tokio::net::UnixStream::pair().unwrap();
        let agent = crate::embedded::EmbeddedAgent::from_test_socket(local);
        let browser = relay.attach_local_peer(HostId([2; 16])).unwrap();
        let (node_tx, node_rx) = tokio::sync::mpsc::channel(8);
        {
            let mut bridges = registry.lock().unwrap();
            let bridge = NodeBridge::start(
                relay
                    .attach_local_peer(HostId(fixture.host.into_bytes()))
                    .unwrap(),
                Arc::clone(&registry),
                fixture.host.into_bytes(),
                Some(RuleWatch { applied, ends }),
            );
            let holder = Holder {
                person: fixture.person.clone(),
                session: fixture.kayg,
                revision: 0,
            };
            assert!(bridge.add(Token([2; 16]), 2, agent, node_rx, holder));
            bridges.insert(fixture.host.into_bytes(), bridge);
        }
        assert!(browser.link(Token([2; 16])));
        tokio::time::timeout(std::time::Duration::from_secs(5), node_tx.closed())
            .await
            .expect("the terminal the newer revision withdrew ends");
    }

    /// A bridge that stops abnormally leaves nothing behind: a pair a lease handed to it that it
    /// never took has its node link forgotten, the queue is closed to later leases, and only the
    /// bridge's own registry entry goes. Before, such a queued pair was dropped with its node link
    /// left registered.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn an_abnormal_bridge_exit_ends_every_pair_handed_to_it() {
        let relay = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let registry = Bridges::default();
        let (local, _node_end) = tokio::net::UnixStream::pair().unwrap();
        let agent = crate::embedded::EmbeddedAgent::from_test_socket(local);
        let (commands, mut queued) = tokio::sync::mpsc::channel(8);
        registry.lock().unwrap().insert(
            [1; 16],
            NodeBridge {
                commands: commands.clone(),
                id: 7,
            },
        );
        // A lease handed over a pair the bridge never took.
        let from_node = agent.browser_link(41);
        commands
            .try_send(BridgeCommand::Add {
                token: Token([2; 16]),
                link: 41,
                agent: agent.clone(),
                from_node,
                holder: holder(),
            })
            .unwrap();
        assert!(agent.has_browser_link(41));

        retire(
            &registry,
            [1; 16],
            7,
            &mut queued,
            relay.attach_local_peer(HostId([1; 16])).unwrap(),
        );
        assert!(
            !agent.has_browser_link(41),
            "the queued pair's node link is forgotten"
        );
        assert!(commands.is_closed(), "no lease can hand it another pair");
        assert!(!registry.lock().unwrap().contains_key(&[1; 16]));
        assert!(
            relay.attach_local_peer(HostId([1; 16])).is_some(),
            "the host's relay place is free"
        );
    }
}
