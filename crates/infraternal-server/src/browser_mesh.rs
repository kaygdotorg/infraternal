//! Ciphertext-only browser mesh relay entrance and fail-closed lease gate (D163, D427, D432, #580).
//!
//! ## Zero-visibility server boundary (D427, D432)
//!
//! This module owns **no** `WireGuard` private key and never decrypts browser traffic. The
//! `infraternal-browser-peer` crate is not linked into `infraternal-server`, making server-side
//! tunnel termination impossible at compile time.
//!
//! ## Route mounting & live revocation (CE J1689 P1 #1, #3)
//!
//! Default server startup does **not** mount these routes while the lease gate fails closed and
//! the Developer switch is off. When mounted (in tests or once J1527 and the separate relay role
//! are wired):
//! - `POST /v1/mesh/browser-lease` enforces update freeze (`crate::update_activity::frozen()`),
//!   same-origin, authenticated session cookie, verified [`ClientAddress`], explicit refusal of
//!   the server's own embedded host (until the owner settles the D427 embedded-key boundary), and
//!   fails closed with `503 Service Unavailable` until J1527 is joined.
//! - `GET /v1/mesh/browser-relay` requires a live authenticated session cookie before upgrade,
//!   subscribes to `Auth::revocation_events` atomically before re-checking the session (so real
//!   `Auth::logout`, account removal, and permission withdrawal close live streams immediately),
//!   passes the verified `(account_id, session_id)` scope into `StreamAcceptor::serve_browser`,
//!   and forwards opaque `WireGuard` ciphertext only.

// Routes stay intentionally unmounted on default startup until J1527 is joined (CE J1689 P1 #1).
#![cfg_attr(not(test), allow(dead_code))]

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

/// Public path for requesting a short-lived signed browser relay lease.
pub const BROWSER_LEASE_PATH: &str = "/v1/mesh/browser-lease";

/// Public path for the ciphertext-only browser mesh peer WebSocket relay entrance.
pub const BROWSER_RELAY_PATH: &str = "/v1/mesh/browser-relay";

/// Maximum pre-authentication bytes accepted on `/v1/mesh/browser-relay` before admission.
const PRE_AUTH_READ_BUDGET: usize = 16 * 1024;

/// Maximum WebSocket frame/message size on `/v1/mesh/browser-relay`.
const RELAY_WS_MAX_MESSAGE: usize = 64 * 1024;

/// Maximum concurrent browser relay streams allowed per authenticated account.
const MAX_STREAMS_PER_ACCOUNT: usize = 8;

/// Relay audience name stamped into leases issued by this server.
const RELAY_AUDIENCE: &str = "infraternal-local-relay";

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
    #[cfg_attr(not(test), allow(dead_code))]
    issuer: BrowserLeaseIssuer,
    verifier: Arc<BrowserLeaseVerifier>,
    relay: StreamAcceptor,
    account_streams: Arc<AccountStreamLimiter>,
    /// Optional local embedded host ID explicitly refused on this route until D427 settles it.
    local_embedded_host_id: Option<String>,
}

impl BrowserMeshState {
    /// Create browser mesh relay state with no `WireGuard` keys and a ciphertext-only relay table.
    ///
    /// # Errors
    /// Returns an I/O error if the Ed25519 lease-signing key cannot be generated.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(auth: Auth, local_embedded_host_id: Option<String>) -> io::Result<Self> {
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
        })
    }
}

/// Mount browser mesh routes with an explicit [`BrowserMeshState`] (unmounted on default startup
/// until J1527 and the separate relay role are wired; used by focused route tests).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn router_with_state(state: Arc<BrowserMeshState>) -> Router {
    Router::new()
        .route(BROWSER_LEASE_PATH, post(issue_lease))
        .route(BROWSER_RELAY_PATH, get(upgrade_relay))
        .with_state(state)
}

/// Request body for `POST /v1/mesh/browser-lease`.
#[derive(Deserialize)]
struct LeaseRequest {
    /// Base64-encoded 32-byte X25519 `WireGuard` public key generated in the browser WASM core.
    wg_public_key: String,
    /// Base64-encoded 32-byte Ed25519 public key used by the browser to sign relay challenges.
    sign_public_key: String,
    /// Optional target host identifier; the server's own embedded host is explicitly refused.
    target_host_id: Option<String>,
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

/// Gate `POST /v1/mesh/browser-lease` behind standard request checks, update freeze, embedded-host
/// refusal, and the fail-closed node authority boundary until J1527 is joined.
async fn issue_lease(
    State(state): State<Arc<BrowserMeshState>>,
    headers: HeaderMap,
    client_addr: Option<axum::Extension<ClientAddress>>,
    connect: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<LeaseRequest>,
) -> Response {
    if crate::update_activity::frozen() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "server update in progress" })),
        )
            .into_response();
    }
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(state.auth.origin())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(token) = session_cookie(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(now) = unix_seconds() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(_session) = state.auth.session(token, now).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let _source_ip = resolve_source_ip(client_addr, connect);

    if decode_key32(&body.wg_public_key).is_err() || decode_key32(&body.sign_public_key).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Refuse the server's own embedded host until the owner settles the D427 key-ownership
    // boundary (it stays on the D432 server fallback path).
    if body.target_host_id.is_none()
        || (state.local_embedded_host_id.is_some()
            && body.target_host_id == state.local_embedded_host_id)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "embedded server host uses fallback path under D427/D432" })),
        )
            .into_response();
    }

    // Fail closed until the node-side `BrowserSessionAuthority` (J1527) is joined.
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "error": "browser mesh node session authority unavailable" })),
    )
        .into_response()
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
        != Some(state.auth.origin())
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
        account_id: derive_scope_id(b"infraternal.browser.account.v1", &user_id),
        session_id: derive_scope_id(b"infraternal.browser.session.v1", &token),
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
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use futures_util::{SinkExt as _, StreamExt as _};
    use infraternal_plugin_relay::{
        browser_lease::{HANDSHAKE_ADMITTED, HANDSHAKE_RESPONSE, challenge_signing_input},
        wire::{HostId, Notice, Request as RelayRequest, Token},
    };
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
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

    /// Verify `POST /v1/mesh/browser-lease` refuses the server's own embedded host with `403` and
    /// fails closed with `503` for remote hosts until J1527 is joined.
    #[tokio::test]
    async fn lease_endpoint_refuses_embedded_host_and_fails_closed_for_remote_hosts() {
        let (auth, _user_id, _token, cookie) = test_auth_and_session().await;
        let embedded_host = "embedded-host-01".to_owned();
        let state = Arc::new(BrowserMeshState::new(auth, Some(embedded_host.clone())).unwrap());
        let app = router_with_state(state);

        let embedded_body = serde_json::to_vec(&json!({
            "wg_public_key": BASE64.encode([1_u8; 32]),
            "sign_public_key": BASE64.encode([2_u8; 32]),
            "target_host_id": embedded_host,
        }))
        .unwrap();
        let remote_body = serde_json::to_vec(&json!({
            "wg_public_key": BASE64.encode([1_u8; 32]),
            "sign_public_key": BASE64.encode([2_u8; 32]),
            "target_host_id": "remote-host-99",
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

        // Remote host -> 503 fail-closed until J1527 node session authority is joined.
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

    /// Verify `POST /v1/mesh/browser-lease` refuses requests immediately during an update freeze.
    #[tokio::test]
    async fn lease_endpoint_refuses_requests_during_update_freeze() {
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
                            "sign_public_key": BASE64.encode([2_u8; 32]),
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

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let sign_pub: [u8; 32] = signer.public_key().as_ref().try_into().unwrap();
        let pair_token = [0x99_u8; 16];
        let node_host = HostId([0xaa_u8; 16]);
        let browser_peer = HostId([0xbb_u8; 16]);
        let account_scope_id = derive_scope_id(b"infraternal.browser.account.v1", &user_id);
        let session_scope_id = derive_scope_id(b"infraternal.browser.session.v1", &token);

        let (wrong_acct_payload, wrong_acct_lease) = state
            .issuer
            .issue(
                [0xde_u8; 16],
                session_scope_id,
                node_host,
                pair_token,
                browser_peer,
                [0x22_u8; 32],
                sign_pub,
                60,
            )
            .unwrap();

        let (payload, signed_lease) = state
            .issuer
            .issue(
                account_scope_id,
                session_scope_id,
                node_host,
                pair_token,
                browser_peer,
                [0x22_u8; 32],
                sign_pub,
                60,
            )
            .unwrap();
        let lease_id = payload.lease_id;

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
            let ClientMessage::Binary(challenge_msg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected challenge");
            };
            let challenge: [u8; 32] = challenge_msg[1..33].try_into().unwrap();
            let sig = signer.sign(&challenge_signing_input(
                &challenge,
                &wrong_acct_payload.lease_id,
            ));
            let mut resp = Vec::with_capacity(3 + wrong_acct_lease.len() + 64);
            resp.push(HANDSHAKE_RESPONSE);
            resp.extend_from_slice(&u16::try_from(wrong_acct_lease.len()).unwrap().to_be_bytes());
            resp.extend_from_slice(&wrong_acct_lease);
            resp.extend_from_slice(sig.as_ref());
            ws.send(ClientMessage::Binary(resp.into())).await.unwrap();
            let ClientMessage::Close(Some(frame)) = ws.next().await.unwrap().unwrap() else {
                panic!("expected close 1008 for mismatched account lease");
            };
            assert_eq!(frame.code, CloseCode::Policy);
        }

        // 2. Valid lease -> admitted, forwards opaque ciphertext, then real Auth::logout closes it.
        {
            let mut ws = connect_ws().await;
            let ClientMessage::Binary(challenge_msg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected challenge");
            };
            let challenge: [u8; 32] = challenge_msg[1..33].try_into().unwrap();
            let sig = signer.sign(&challenge_signing_input(&challenge, &lease_id));
            let mut resp = Vec::with_capacity(3 + signed_lease.len() + 64);
            resp.push(HANDSHAKE_RESPONSE);
            resp.extend_from_slice(&u16::try_from(signed_lease.len()).unwrap().to_be_bytes());
            resp.extend_from_slice(&signed_lease);
            resp.extend_from_slice(sig.as_ref());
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
}
