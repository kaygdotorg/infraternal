//! Browser mesh peer admission and single-terminal `WireGuard` bridge (D163, #580).
//!
//! Exposes two same-origin routes for authenticated browser sessions:
//! - `POST /v1/mesh/browser-lease`: verifies the browser's signed-in session cookie, issues a
//!   short-lived Ed25519-signed relay admission lease bound to the browser's `WireGuard` and
//!   challenge-signing public keys, and prepares a bounded server-side `WireGuard` peer on the
//!   relay for that user.
//! - `GET /v1/mesh/browser-relay`: upgrades a same-origin WebSocket, runs the relay's signed-lease
//!   and challenge-proof verification (closing with WebSocket code `1008` on unsigned, expired,
//!   or replayed leases), and forwards `WireGuard` ciphertext frames through `infraternal_plugin_relay`.
//!
//! Inside the encrypted `WireGuard` tunnel, slice 1 carries `infraternal-protocol` leg-A mux frames
//! for at most one terminal session per browser peer (`terminal.open`, `Attach`, `Input`,
//! `Output`, `Snapshot`, `Ack`, `Credit`, `Resize`, `Ping`/`Pong`, `Close`), reusing the server's
//! real `EmbeddedAgent` PTY path and D235 login-access grants.

use crate::{
    auth::Auth,
    embedded::{AttachmentHandle, EmbeddedAgent, TerminalOutput, TerminalSize},
    websocket::session_cookie,
};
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
use futures_util::{SinkExt, StreamExt};
use infraternal_browser_peer::{BrowserPeer, LocalKey, PeerEvent};
use infraternal_plugin_relay::{
    browser_lease::{BrowserLeaseIssuer, BrowserLeaseVerifier},
    relay::{Limits, LocalRelayEvent, LocalRelayPeer, StreamAcceptor},
    wire::{HostId, LinkId, Notice, Token},
};
use infraternal_protocol::{Frame, MAX_FRAME_LEN, decode_muxed_frame, encode_muxed_frame_into};
use rand::random;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqlitePool;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Semaphore, mpsc},
};

/// Public path for requesting a short-lived signed browser relay lease.
pub const BROWSER_LEASE_PATH: &str = "/v1/mesh/browser-lease";

/// Public path for the browser mesh peer WebSocket relay entrance.
pub const BROWSER_RELAY_PATH: &str = "/v1/mesh/browser-relay";

/// Lifetime of one issued browser relay admission lease in seconds.
const BROWSER_LEASE_TTL_SECS: i64 = 60;

/// Maximum time an issued lease's bridge waits for the browser peer to link on the relay.
const BRIDGE_LINK_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum concurrent browser mesh terminal bridges allowed per server process.
const MAX_ACTIVE_BRIDGES: usize = 64;

/// Maximum pre-authentication bytes accepted on `/v1/mesh/browser-relay` before admission.
const PRE_AUTH_READ_BUDGET: usize = 16 * 1024;

/// Maximum WebSocket frame/message size on `/v1/mesh/browser-relay`.
const RELAY_WS_MAX_MESSAGE: usize = 64 * 1024;

/// Fixed mesh IPv4 address for the server-side browser-peer bridge.
const SERVER_BRIDGE_IPV4: [u8; 4] = [10, 254, 0, 1];

/// `WireGuard` keepalive/timer tick interval on the server bridge.
const PEER_TIMER_INTERVAL: Duration = Duration::from_millis(250);

/// Leg-A control stream identifier.
const CONTROL_STREAM: u32 = 0;

/// Relay audience name stamped into leases issued by this server.
const RELAY_AUDIENCE: &str = "infraternal-local-relay";

/// Shared state for browser mesh peer lease issuance and relay admission.
pub(crate) struct BrowserMeshState {
    auth: Auth,
    pool: SqlitePool,
    agent: EmbeddedAgent,
    issuer: BrowserLeaseIssuer,
    verifier: Arc<BrowserLeaseVerifier>,
    relay: StreamAcceptor,
    server_key: Arc<LocalKey>,
    active_bridges: Arc<Semaphore>,
    next_peer_host: AtomicU16,
    next_leg_b_stream: AtomicU32,
}

impl BrowserMeshState {
    /// Create browser mesh admission state backed by an in-process relay forwarding table.
    ///
    /// # Errors
    /// Returns an I/O error if the Ed25519 lease-signing key cannot be generated.
    pub(crate) fn new(auth: Auth, pool: SqlitePool, agent: EmbeddedAgent) -> io::Result<Self> {
        let deployment_id: [u8; 16] = random();
        let issuer = BrowserLeaseIssuer::generate(deployment_id, RELAY_AUDIENCE.to_owned())?;
        let verifier = Arc::new(issuer.verifier());
        let relay = StreamAcceptor::in_process(Limits::default(), Arc::new(|_| true));
        let server_key = Arc::new(LocalKey::generate_native());
        Ok(Self {
            auth,
            pool,
            agent,
            issuer,
            verifier,
            relay,
            server_key,
            active_bridges: Arc::new(Semaphore::new(MAX_ACTIVE_BRIDGES)),
            next_peer_host: AtomicU16::new(1),
            next_leg_b_stream: AtomicU32::new(0x4000_0000),
        })
    }

    /// Allocate a unique even leg-B stream identifier for an attached mesh terminal.
    fn allocate_leg_b_stream(&self) -> u32 {
        self.next_leg_b_stream.fetch_add(2, Ordering::Relaxed)
    }

    /// Allocate a unique mesh IPv4 address in `10.254.2.1..10.254.254.254` for a browser peer.
    fn allocate_browser_ipv4(&self) -> [u8; 4] {
        let seq = self.next_peer_host.fetch_add(1, Ordering::Relaxed);
        let third = u8::try_from(2 + (seq / 250) % 250).unwrap_or(2);
        let fourth = u8::try_from(1 + (seq % 250)).unwrap_or(1);
        [10, 254, third, fourth]
    }
}

/// Mount `/v1/mesh/browser-lease` and `/v1/mesh/browser-relay` on the server router.
pub(crate) fn router(auth: Auth, pool: SqlitePool, agent: EmbeddedAgent) -> io::Result<Router> {
    let state = Arc::new(BrowserMeshState::new(auth, pool, agent)?);
    Ok(router_with_state(state))
}

/// Mount browser mesh routes with an explicit [`BrowserMeshState`] (also used by unit tests).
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
}

/// Response body returned by `POST /v1/mesh/browser-lease`.
#[derive(Serialize, Deserialize)]
struct LeaseResponse {
    /// Base64-encoded wire bytes of the coordinator-signed browser relay lease.
    lease: String,
    /// Base64-encoded 16-byte unique lease identifier used in challenge signing.
    lease_id: String,
    /// Base64-encoded 16-byte opaque relay pair token linking browser and server bridge.
    pair_token: String,
    /// Base64-encoded 32-byte `WireGuard` public key of the server's browser-peer bridge.
    server_wg_public_key: String,
    /// Mesh IPv4 address assigned to this browser peer inside the `WireGuard` tunnel.
    browser_ipv4: String,
    /// Mesh IPv4 address of the server-side terminal bridge inside the `WireGuard` tunnel.
    server_ipv4: String,
    /// Same-origin WebSocket path for the browser relay entrance.
    relay_path: String,
    /// Unix timestamp in seconds when the lease expires.
    expires_at: i64,
}

/// Issue a short-lived signed browser relay lease for an authenticated browser session.
async fn issue_lease(
    State(state): State<Arc<BrowserMeshState>>,
    headers: HeaderMap,
    Json(body): Json<LeaseRequest>,
) -> Response {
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
    let Ok(session) = state.auth.session(token, now).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let Ok(wg_pub) = decode_key32(&body.wg_public_key) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(sign_pub) = decode_key32(&body.sign_public_key) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let Ok(bridge_permit) = state.active_bridges.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };

    let browser_peer_id = HostId(uuid::Uuid::new_v4().into_bytes());
    let server_bridge_id = HostId(uuid::Uuid::new_v4().into_bytes());
    let pair_token = Token(random());
    let browser_ipv4 = state.allocate_browser_ipv4();

    let Ok((payload, signed_lease)) = state.issuer.issue(
        [0_u8; 16],
        server_bridge_id,
        pair_token.0,
        browser_peer_id,
        wg_pub,
        sign_pub,
        BROWSER_LEASE_TTL_SECS,
    ) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let Some(local_peer) = state.relay.attach_local_peer(server_bridge_id) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !local_peer.link(pair_token) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    let Ok(wg_peer) = state
        .server_key
        .connect(&wg_pub, &SERVER_BRIDGE_IPV4, &browser_ipv4)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let bridge_state = Arc::clone(&state);
    let user_id = session.user_id;
    let session_token = token.to_owned();
    tokio::spawn(async move {
        let _permit = bridge_permit;
        run_terminal_bridge(
            bridge_state,
            local_peer,
            wg_peer,
            pair_token,
            user_id,
            session_token,
        )
        .await;
    });

    let response = LeaseResponse {
        lease: BASE64.encode(&signed_lease),
        lease_id: BASE64.encode(payload.lease_id),
        pair_token: BASE64.encode(pair_token.0),
        server_wg_public_key: BASE64.encode(state.server_key.public_key_array()),
        browser_ipv4: Ipv4Addr::from(browser_ipv4).to_string(),
        server_ipv4: Ipv4Addr::from(SERVER_BRIDGE_IPV4).to_string(),
        relay_path: BROWSER_RELAY_PATH.to_owned(),
        expires_at: payload.expires_at,
    };
    (StatusCode::OK, Json(response)).into_response()
}

/// Upgrade a same-origin WebSocket to the browser relay entrance and verify the signed lease.
async fn upgrade_relay(
    State(state): State<Arc<BrowserMeshState>>,
    headers: HeaderMap,
    connect: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    ws: WebSocketUpgrade,
) -> Response {
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(state.auth.origin())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let source_ip = connect
        .map(|axum::Extension(info)| info.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ws.max_message_size(RELAY_WS_MAX_MESSAGE)
        .max_frame_size(RELAY_WS_MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            let mut stream = WsByteStream::new(socket, PRE_AUTH_READ_BUDGET);
            let budget_lifted = stream.budget_lifted_flag();
            let (_revoked_tx, revoked_rx) = tokio::sync::watch::channel(false);
            let result = state
                .relay
                .serve_browser(
                    &mut stream,
                    source_ip,
                    &state.verifier,
                    revoked_rx,
                    move || {
                        budget_lifted.store(true, Ordering::Release);
                    },
                )
                .await;
            if result.is_err() {
                stream.close_policy("lease refused").await;
            }
        })
}

/// Drive the server-side `GotaTun` peer over `local_peer` and bridge one terminal session.
async fn run_terminal_bridge(
    state: Arc<BrowserMeshState>,
    mut local_peer: LocalRelayPeer,
    mut wg_peer: BrowserPeer,
    pair_token: Token,
    user_id: String,
    session_token: String,
) {
    // Wait until the browser peer connects to the relay and links with `pair_token`.
    let link_id = match tokio::time::timeout(BRIDGE_LINK_TIMEOUT, async {
        while let Some(notice) = local_peer.recv_notice().await {
            if let Notice::Linked { token, id } = notice
                && token == pair_token
            {
                return Some(id);
            }
        }
        None
    })
    .await
    {
        Ok(Some(id)) => id,
        _ => return,
    };

    let mut wire_buf = BytesMut::with_capacity(4096);
    let mut encode_buf = Vec::with_capacity(4096);
    let mut welcomed = false;
    let mut opened_session: Option<[u8; 16]> = None;
    let mut attached_stream_id: Option<u32> = None;
    let mut attached_handle: Option<AttachmentHandle> = None;
    let mut output_rx: Option<mpsc::Receiver<TerminalOutput>> = None;
    let mut timer = tokio::time::interval(PEER_TIMER_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            event = local_peer.recv() => {
                match event {
                    Some(LocalRelayEvent::Notice(Notice::Unlinked { token })) if token == pair_token => break,
                    Some(LocalRelayEvent::Notice(_)) => {}
                    None => break,
                    Some(LocalRelayEvent::Datagram(packet)) => {
                        if packet.len() <= infraternal_plugin_relay::wire::HEADER {
                            continue;
                        }
                        let Ok(events) = wg_peer.receive_datagram_events(&packet[infraternal_plugin_relay::wire::HEADER..]) else {
                            break;
                        };
                        for event in events {
                            match event {
                                PeerEvent::SendToRelay(wg_frame) => {
                                    local_peer.send_datagram(link_id, &wg_frame);
                                }
                                PeerEvent::Message(payload) => {
                                    if wire_buf.len().saturating_add(payload.len()) > MAX_FRAME_LEN + 1024 {
                                        return;
                                    }
                                    wire_buf.extend_from_slice(&payload);
                                    while !wire_buf.is_empty() {
                                        let decoded = match decode_muxed_frame(&wire_buf) {
                                            Ok(frame) => frame,
                                            Err(infraternal_protocol::DecodeError::Incomplete) => break,
                                            Err(_) => return,
                                        };
                                        let consumed = decoded.wire_len;
                                        let stream_id = decoded.stream_id;
                                        let frame = decoded.frame;
                                        let keep_going = handle_mesh_frame(
                                            &state,
                                            &local_peer,
                                            link_id,
                                            &mut wg_peer,
                                            &mut encode_buf,
                                            &user_id,
                                            &session_token,
                                            &mut welcomed,
                                            &mut opened_session,
                                            &mut attached_stream_id,
                                            &mut attached_handle,
                                            &mut output_rx,
                                            stream_id,
                                            frame,
                                        ).await;
                                        let _ = wire_buf.split_to(consumed);
                                        if !keep_going {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            output = async {
                match output_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(stream_id) = attached_stream_id else {
                    output_rx = None;
                    continue;
                };
                match output {
                    Some(TerminalOutput::Output { out_seq, bytes }) => {
                        send_wire_frame(&local_peer, link_id, &mut wg_peer, &mut encode_buf, stream_id, &Frame::Output { out_seq, bytes: &bytes });
                    }
                    Some(TerminalOutput::Snapshot { out_seq, bytes }) => {
                        send_wire_frame(&local_peer, link_id, &mut wg_peer, &mut encode_buf, stream_id, &Frame::Snapshot { out_seq, bytes: &bytes });
                    }
                    Some(TerminalOutput::Ack { in_seq_acked }) => {
                        send_wire_frame(&local_peer, link_id, &mut wg_peer, &mut encode_buf, stream_id, &Frame::Ack { in_seq_acked });
                    }
                    Some(TerminalOutput::Event { event_json }) => {
                        send_wire_frame(&local_peer, link_id, &mut wg_peer, &mut encode_buf, stream_id, &Frame::Event { sub_id: 0, event_json: &event_json });
                    }
                    Some(TerminalOutput::Closed { code, reason, .. }) => {
                        send_wire_frame(&local_peer, link_id, &mut wg_peer, &mut encode_buf, stream_id, &Frame::Close { code, reason });
                        attached_stream_id = None;
                        attached_handle = None;
                        output_rx = None;
                    }
                    Some(TerminalOutput::Reconnecting | TerminalOutput::LinkDoubt | TerminalOutput::Recovered) => {}
                    None => {
                        send_wire_frame(&local_peer, link_id, &mut wg_peer, &mut encode_buf, stream_id, &Frame::Close { code: 1000, reason: "terminal stream ended" });
                        attached_stream_id = None;
                        attached_handle = None;
                        output_rx = None;
                    }
                }
            }
            _ = timer.tick() => {
                if let Some(wg_frame) = wg_peer.poll_timer_native() {
                    local_peer.send_datagram(link_id, &wg_frame);
                }
            }
        }
    }
}

/// Process one decoded leg-A mux frame inside the encrypted browser-mesh tunnel.
async fn handle_mesh_frame(
    state: &BrowserMeshState,
    local_peer: &LocalRelayPeer,
    link_id: LinkId,
    wg_peer: &mut BrowserPeer,
    encode_buf: &mut Vec<u8>,
    user_id: &str,
    session_token: &str,
    welcomed: &mut bool,
    opened_session: &mut Option<[u8; 16]>,
    attached_stream_id: &mut Option<u32>,
    attached_handle: &mut Option<AttachmentHandle>,
    output_rx: &mut Option<mpsc::Receiver<TerminalOutput>>,
    stream_id: u32,
    frame: Frame<'_>,
) -> bool {
    match frame {
        Frame::Hello { .. } if stream_id == CONTROL_STREAM && !*welcomed => {
            *welcomed = true;
            send_wire_frame(
                local_peer,
                link_id,
                wg_peer,
                encode_buf,
                CONTROL_STREAM,
                &Frame::Hello {
                    version: 1,
                    caps: 0,
                    client_info: "infraternal-mesh-peer/0.1",
                },
            );
            let connection_id: [u8; 16] = random();
            let resume_token: [u8; 32] = random();
            send_wire_frame(
                local_peer,
                link_id,
                wg_peer,
                encode_buf,
                CONTROL_STREAM,
                &Frame::Welcome {
                    connection_id: &connection_id,
                    resume_token: &resume_token,
                    resume_window_seconds: 0,
                    session_incarnation: None,
                },
            );
            true
        }
        Frame::Ping { nonce, sent_us } if stream_id == CONTROL_STREAM => {
            send_wire_frame(
                local_peer,
                link_id,
                wg_peer,
                encode_buf,
                CONTROL_STREAM,
                &Frame::Pong { nonce, sent_us },
            );
            true
        }
        Frame::Call {
            call_id,
            action_id,
            input_json,
        } if stream_id == CONTROL_STREAM && *welcomed => {
            handle_mesh_call(
                state,
                local_peer,
                link_id,
                wg_peer,
                encode_buf,
                user_id,
                session_token,
                opened_session,
                call_id,
                action_id,
                input_json,
            )
            .await;
            true
        }
        Frame::AttachTerm {
            session_id,
            last_out_seq,
            last_in_seq,
        } if stream_id != CONTROL_STREAM && *welcomed => {
            if attached_stream_id.is_some() {
                send_wire_frame(
                    local_peer,
                    link_id,
                    wg_peer,
                    encode_buf,
                    stream_id,
                    &Frame::Close {
                        code: 1008,
                        reason: "slice 1 allows one mesh terminal",
                    },
                );
                return true;
            }
            let owns_session = if *opened_session == Some(*session_id) {
                true
            } else if let Ok(now) = unix_seconds()
                && state.auth.session(session_token, now).await.is_ok()
            {
                // Allow re-attaching an existing local session owned by this user (e.g. after waking a hidden tab, D422).
                sqlx::query_scalar::<_, i64>(
                    "SELECT 1 FROM terminal_sessions WHERE id = ?1 AND user_id = ?2 AND remote_host_id IS NULL LIMIT 1",
                )
                .bind(session_id.as_slice())
                .bind(user_id)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten()
                .is_some()
            } else {
                false
            };
            if !owns_session {
                send_wire_frame(
                    local_peer,
                    link_id,
                    wg_peer,
                    encode_buf,
                    stream_id,
                    &Frame::Close {
                        code: 1008,
                        reason: "unknown mesh terminal session",
                    },
                );
                return true;
            }
            *opened_session = Some(*session_id);
            let leg_b_stream = state.allocate_leg_b_stream();
            match state
                .agent
                .attach_browser(*session_id, last_out_seq, last_in_seq, leg_b_stream)
                .await
            {
                Ok(attachment) => {
                    let (handle, rx) = attachment.split();
                    *attached_stream_id = Some(stream_id);
                    *attached_handle = Some(handle);
                    *output_rx = Some(rx);
                }
                Err(_) => {
                    send_wire_frame(
                        local_peer,
                        link_id,
                        wg_peer,
                        encode_buf,
                        stream_id,
                        &Frame::Close {
                            code: 1011,
                            reason: "could not attach mesh terminal",
                        },
                    );
                }
            }
            true
        }
        Frame::Input { .. } | Frame::Credit { .. } | Frame::Resize { .. }
            if Some(stream_id) == *attached_stream_id =>
        {
            if let Some(handle) = attached_handle.as_ref() {
                let mut forwarded = Vec::with_capacity(64);
                // `AttachmentHandle::send_frame` expects the browser's odd leg-A stream_id and rewrites it to leg B internally.
                if encode_muxed_frame_into(stream_id, &frame, &mut forwarded).is_ok() {
                    let _ = handle.send_frame(Bytes::from(forwarded)).await;
                }
            }
            true
        }
        Frame::Close { .. } if Some(stream_id) == *attached_stream_id => {
            *attached_stream_id = None;
            *attached_handle = None;
            *output_rx = None;
            true
        }
        Frame::Close { .. } if stream_id == CONTROL_STREAM => false,
        _ => true,
    }
}

/// Handle a control-stream `Call` inside the browser-mesh tunnel (Slice 1: `terminal.open`).
async fn handle_mesh_call(
    state: &BrowserMeshState,
    local_peer: &LocalRelayPeer,
    link_id: LinkId,
    wg_peer: &mut BrowserPeer,
    encode_buf: &mut Vec<u8>,
    user_id: &str,
    session_token: &str,
    opened_session: &mut Option<[u8; 16]>,
    call_id: u32,
    action: &str,
    input_json: &[u8],
) {
    if action != "ssh.session.open" && action != "terminal.open" {
        let payload = json!({"error": "unsupported action on browser mesh slice 1"}).to_string();
        send_wire_frame(
            local_peer,
            link_id,
            wg_peer,
            encode_buf,
            CONTROL_STREAM,
            &Frame::Result {
                call_id,
                ok: false,
                json: payload.as_bytes(),
            },
        );
        return;
    }
    if opened_session.is_some() {
        let payload = json!({"error": "one mesh terminal per peer in slice 1"}).to_string();
        send_wire_frame(
            local_peer,
            link_id,
            wg_peer,
            encode_buf,
            CONTROL_STREAM,
            &Frame::Result {
                call_id,
                ok: false,
                json: payload.as_bytes(),
            },
        );
        return;
    }
    let Ok(now) = unix_seconds() else {
        return;
    };
    if state.auth.session(session_token, now).await.is_err() {
        let payload = json!({"error": "unauthorized"}).to_string();
        send_wire_frame(
            local_peer,
            link_id,
            wg_peer,
            encode_buf,
            CONTROL_STREAM,
            &Frame::Result {
                call_id,
                ok: false,
                json: payload.as_bytes(),
            },
        );
        return;
    }
    #[derive(Deserialize, Default)]
    struct OpenInput {
        #[serde(default)]
        cols: u16,
        #[serde(default)]
        rows: u16,
    }
    let parsed: OpenInput = serde_json::from_slice(input_json).unwrap_or_default();
    let cols = if parsed.cols == 0 { 80 } else { parsed.cols };
    let rows = if parsed.rows == 0 { 24 } else { parsed.rows };
    let Ok(person) = uuid::Uuid::parse_str(user_id) else {
        return;
    };
    let Ok(grant) = crate::login_access::grant(&state.pool, user_id, None).await else {
        let payload = json!({"error": "login grant unavailable"}).to_string();
        send_wire_frame(
            local_peer,
            link_id,
            wg_peer,
            encode_buf,
            CONTROL_STREAM,
            &Frame::Result {
                call_id,
                ok: false,
                json: payload.as_bytes(),
            },
        );
        return;
    };
    #[cfg(feature = "ssh")]
    let account = crate::preferred_accounts::resolve(
        &state.pool,
        user_id,
        &crate::auth::hash(session_token),
        None,
    )
    .await
    .ok()
    .flatten();
    #[cfg(not(feature = "ssh"))]
    let account = None;
    match state
        .agent
        .open_for_with_metadata(
            TerminalSize {
                cols,
                rows,
                px_w: 0,
                px_h: 0,
            },
            person,
            account,
            grant,
        )
        .await
    {
        Ok(opened) => {
            let recorded = crate::terminal_session_record::record(
                &state.auth,
                &state.pool,
                crate::terminal_session_record::NewSession {
                    session_id: opened.session_id,
                    user_id,
                    host: None,
                    session_token,
                    now,
                },
            )
            .await;
            if !recorded {
                let payload = json!({"error": "could not record terminal session"}).to_string();
                send_wire_frame(
                    local_peer,
                    link_id,
                    wg_peer,
                    encode_buf,
                    CONTROL_STREAM,
                    &Frame::Result {
                        call_id,
                        ok: false,
                        json: payload.as_bytes(),
                    },
                );
                return;
            }
            *opened_session = Some(opened.session_id);
            let id_str = uuid::Uuid::from_bytes(opened.session_id).to_string();
            let payload = json!({
                "session_id": id_str,
                "account": opened.account,
            })
            .to_string();
            send_wire_frame(
                local_peer,
                link_id,
                wg_peer,
                encode_buf,
                CONTROL_STREAM,
                &Frame::Result {
                    call_id,
                    ok: true,
                    json: payload.as_bytes(),
                },
            );
        }
        Err(_) => {
            let payload = json!({"error": "could not open terminal"}).to_string();
            send_wire_frame(
                local_peer,
                link_id,
                wg_peer,
                encode_buf,
                CONTROL_STREAM,
                &Frame::Result {
                    call_id,
                    ok: false,
                    json: payload.as_bytes(),
                },
            );
        }
    }
}

/// Encode one leg-A wire frame, encrypt it via `wg_peer`, and send every resulting datagram.
fn send_wire_frame(
    local_peer: &LocalRelayPeer,
    link_id: LinkId,
    wg_peer: &mut BrowserPeer,
    encode_buf: &mut Vec<u8>,
    stream_id: u32,
    frame: &Frame<'_>,
) {
    encode_buf.clear();
    if encode_muxed_frame_into(stream_id, frame, encode_buf).is_err() {
        return;
    }
    if let Ok(datagrams) = wg_peer.send_message_frames(encode_buf) {
        for datagram in datagrams {
            local_peer.send_datagram(link_id, &datagram);
        }
    }
}

/// Decode a base64-encoded 32-byte public key.
fn decode_key32(encoded: &str) -> Result<[u8; 32], ()> {
    let bytes = BASE64.decode(encoded.as_bytes()).map_err(|_| ())?;
    bytes.try_into().map_err(|_| ())
}

/// Current wall-clock time as Unix seconds.
fn unix_seconds() -> Result<i64, ()> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())
        .and_then(|d| i64::try_from(d.as_secs()).map_err(|_| ()))
}

/// Adapts an Axum [`WebSocket`] into an `AsyncRead + AsyncWrite` byte stream with a pre-auth
/// byte budget, allowing `StreamAcceptor::serve_browser` to drive it directly and letting the
/// caller send WebSocket close code `1008` when admission is refused.
struct WsByteStream {
    socket: WebSocket,
    read_buf: BytesMut,
    write_buf: Vec<u8>,
    pre_auth_remaining: Arc<AtomicUsize>,
    budget_lifted: Arc<AtomicBool>,
}

impl WsByteStream {
    /// Wrap `socket` with a bounded pre-authentication read budget.
    fn new(socket: WebSocket, pre_auth_budget: usize) -> Self {
        Self {
            socket,
            read_buf: BytesMut::new(),
            write_buf: Vec::new(),
            pre_auth_remaining: Arc::new(AtomicUsize::new(pre_auth_budget)),
            budget_lifted: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Return a handle that lifts the pre-auth read cap once the relay admits the browser peer.
    fn budget_lifted_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.budget_lifted)
    }

    /// Send a WebSocket Close frame with code `1008` (Policy Violation) and close the socket.
    async fn close_policy(mut self, reason: &'static str) {
        let _ = self
            .socket
            .send(Message::Close(Some(CloseFrame {
                code: 1008,
                reason: reason.into(),
            })))
            .await;
        let _ = self.socket.close().await;
    }

    /// Charge `bytes` against the pre-auth budget if admission has not completed yet.
    fn charge_pre_auth(&self, bytes: usize) -> bool {
        if self.budget_lifted.load(Ordering::Acquire) {
            return true;
        }
        let mut current = self.pre_auth_remaining.load(Ordering::Relaxed);
        loop {
            if bytes > current {
                return false;
            }
            match self.pre_auth_remaining.compare_exchange_weak(
                current,
                current - bytes,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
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
        loop {
            match self.socket.poll_next_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error.to_string())));
                }
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if !self.charge_pre_auth(data.len().max(1)) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "pre-auth byte budget exceeded",
                        )));
                    }
                    if data.is_empty() {
                        continue;
                    }
                    let take = buf.remaining().min(data.len());
                    buf.put_slice(&data[..take]);
                    if take < data.len() {
                        self.read_buf.extend_from_slice(&data[take..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(Message::Ping(payload) | Message::Pong(payload)))) => {
                    if !self.charge_pre_auth(payload.len().max(2)) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "pre-auth control budget exceeded",
                        )));
                    }
                }
                Poll::Ready(Some(Ok(Message::Text(_)))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected text frame on binary relay",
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
            match self.socket.poll_ready_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(io::Error::other(error.to_string())));
                }
                Poll::Ready(Ok(())) => {
                    let payload = Bytes::from(std::mem::take(&mut self.write_buf));
                    if let Err(error) = self.socket.start_send_unpin(Message::Binary(payload)) {
                        return Poll::Ready(Err(io::Error::other(error.to_string())));
                    }
                }
            }
        }
        match self.socket.poll_flush_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::other(error.to_string()))),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.socket.poll_close_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::other(error.to_string()))),
        }
    }
}

/// Unit and route tests for browser mesh lease issuance and relay admission.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use infraternal_plugin_relay::{
        browser_lease::{
            HANDSHAKE_ADMITTED, HANDSHAKE_CHALLENGE, HANDSHAKE_RESPONSE, challenge_signing_input,
        },
        wire::Request,
    };
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use sha2::Digest as _;
    use tokio_tungstenite::tungstenite::{
        Message as ClientMessage, client::IntoClientRequest, protocol::frame::coding::CloseCode,
    };
    use tower::ServiceExt;

    /// Build an in-memory SQLite + Auth + `BrowserMeshState` fixture with one signed-in owner.
    async fn test_state() -> (Arc<BrowserMeshState>, String) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let auth = crate::auth::Auth::new(pool.clone(), "test.example", "https://test.example")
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
        let token = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        let digest = sha2::Sha256::digest(token.as_bytes());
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
        let (agent_stream, _peer) = tokio::net::UnixStream::pair().unwrap();
        let state = Arc::new(
            BrowserMeshState::new(auth, pool, EmbeddedAgent::from_test_socket(agent_stream))
                .unwrap(),
        );
        (state, token.to_owned())
    }

    /// Generate an ephemeral Ed25519 key pair and its raw 32-byte public key for tests.
    fn new_ed25519() -> (Ed25519KeyPair, [u8; 32]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_key: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        (pair, pub_key)
    }

    /// Verify `POST /v1/mesh/browser-lease` rejects cross-origin and unauthenticated requests.
    #[tokio::test]
    async fn browser_lease_requires_same_origin_and_session() {
        let (state, token) = test_state().await;
        let app = router_with_state(state);
        let (_, sign_pub) = new_ed25519();
        let wg_key = LocalKey::generate_native();
        let body = serde_json::to_vec(&json!({
            "wg_public_key": BASE64.encode(wg_key.public_key_array()),
            "sign_public_key": BASE64.encode(sign_pub),
        }))
        .unwrap();

        // Wrong origin -> 403.
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(BROWSER_LEASE_PATH)
            .header(header::ORIGIN, "https://evil.example")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, format!("__Host-infraternal={token}"))
            .body(axum::body::Body::from(body.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Missing session -> 401.
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(BROWSER_LEASE_PATH)
            .header(header::ORIGIN, "https://test.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// Verify the browser relay admits a valid signed lease once and refuses unsigned or replayed leases with 1008.
    #[tokio::test]
    async fn relay_admits_signed_lease_and_refuses_unsigned_and_replayed_with_1008() {
        let (state, token) = test_state().await;
        let app = router_with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let (signer, sign_pub) = new_ed25519();
        let wg_key = LocalKey::generate_native();
        let body = serde_json::to_vec(&json!({
            "wg_public_key": BASE64.encode(wg_key.public_key_array()),
            "sign_public_key": BASE64.encode(sign_pub),
        }))
        .unwrap();
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(BROWSER_LEASE_PATH)
            .header(header::ORIGIN, "https://test.example")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, format!("__Host-infraternal={token}"))
            .body(axum::body::Body::from(body))
            .unwrap();
        let resp = router_with_state(Arc::clone(&state))
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let lease_resp: LeaseResponse = serde_json::from_slice(&bytes).unwrap();
        let signed_lease = BASE64.decode(&lease_resp.lease).unwrap();
        let lease_id: [u8; 16] = BASE64
            .decode(&lease_resp.lease_id)
            .unwrap()
            .try_into()
            .unwrap();
        let pair_token: [u8; 16] = BASE64
            .decode(&lease_resp.pair_token)
            .unwrap()
            .try_into()
            .unwrap();
        let server_wg_pub = BASE64.decode(&lease_resp.server_wg_public_key).unwrap();
        let browser_ip: Ipv4Addr = lease_resp.browser_ipv4.parse().unwrap();
        let server_ip: Ipv4Addr = lease_resp.server_ipv4.parse().unwrap();

        let connect_ws = || async {
            let mut req = format!("ws://{addr}{BROWSER_RELAY_PATH}")
                .into_client_request()
                .unwrap();
            req.headers_mut()
                .insert(header::ORIGIN, "https://test.example".parse().unwrap());
            tokio_tungstenite::connect_async(req).await.unwrap().0
        };

        // 1. Unsigned (tampered signature) lease -> close code 1008.
        {
            let mut ws = connect_ws().await;
            let ClientMessage::Binary(challenge_msg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected challenge");
            };
            assert_eq!(challenge_msg.len(), 33);
            assert_eq!(challenge_msg[0], HANDSHAKE_CHALLENGE);
            let challenge: [u8; 32] = challenge_msg[1..33].try_into().unwrap();
            let mut unsigned = signed_lease.clone();
            let sig_start = unsigned.len() - 64;
            unsigned[sig_start..].fill(0);
            let sig = signer.sign(&challenge_signing_input(&challenge, &lease_id));
            let mut resp_frame = Vec::with_capacity(3 + unsigned.len() + 64);
            resp_frame.push(HANDSHAKE_RESPONSE);
            resp_frame.extend_from_slice(&u16::try_from(unsigned.len()).unwrap().to_be_bytes());
            resp_frame.extend_from_slice(&unsigned);
            resp_frame.extend_from_slice(sig.as_ref());
            ws.send(ClientMessage::Binary(resp_frame.into()))
                .await
                .unwrap();
            let close = ws.next().await.unwrap().unwrap();
            let ClientMessage::Close(Some(frame)) = close else {
                panic!("expected close 1008 for unsigned lease, got {close:?}");
            };
            assert_eq!(frame.code, CloseCode::Policy);
        }

        // 2. Valid signed lease -> admitted, links, completes WireGuard handshake + Hello/Welcome.
        {
            let mut ws = connect_ws().await;
            let ClientMessage::Binary(challenge_msg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected challenge");
            };
            let challenge: [u8; 32] = challenge_msg[1..33].try_into().unwrap();
            let sig = signer.sign(&challenge_signing_input(&challenge, &lease_id));
            let mut resp_frame = Vec::with_capacity(3 + signed_lease.len() + 64);
            resp_frame.push(HANDSHAKE_RESPONSE);
            resp_frame.extend_from_slice(&u16::try_from(signed_lease.len()).unwrap().to_be_bytes());
            resp_frame.extend_from_slice(&signed_lease);
            resp_frame.extend_from_slice(sig.as_ref());
            ws.send(ClientMessage::Binary(resp_frame.into()))
                .await
                .unwrap();
            let ClientMessage::Binary(admitted) = ws.next().await.unwrap().unwrap() else {
                panic!("expected admission ack");
            };
            assert_eq!(admitted.as_ref(), &[HANDSHAKE_ADMITTED]);

            // Send Link(pair_token).
            let link_bytes = Request::Link(Token(pair_token)).encode();
            let mut link_frame = vec![0_u8, 0, u8::try_from(link_bytes.len()).unwrap()];
            link_frame.extend_from_slice(&link_bytes);
            ws.send(ClientMessage::Binary(link_frame.into()))
                .await
                .unwrap();

            // Receive Linked notice.
            let ClientMessage::Binary(linked_msg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected linked notice");
            };
            assert_eq!(linked_msg[0], 0);
            assert_eq!(linked_msg[3], 0x81);
            let link_id = u32::from_be_bytes(linked_msg[20..24].try_into().unwrap());

            // Drive WireGuard handshake.
            let mut peer = wg_key
                .connect(&server_wg_pub, &browser_ip.octets(), &server_ip.octets())
                .unwrap();
            let init = peer.initiate_native().unwrap();
            let send_dg = |dg: &[u8]| {
                let total = 4 + dg.len();
                let mut out = Vec::with_capacity(3 + total);
                out.push(1);
                out.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
                out.extend_from_slice(&link_id.to_be_bytes());
                out.extend_from_slice(dg);
                out
            };
            ws.send(ClientMessage::Binary(send_dg(&init).into()))
                .await
                .unwrap();
            let ClientMessage::Binary(resp_dg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected handshake response datagram");
            };
            let events = peer.receive_datagram_events(&resp_dg[7..]).unwrap();
            for event in events {
                if let PeerEvent::SendToRelay(keepalive) = event {
                    ws.send(ClientMessage::Binary(send_dg(&keepalive).into()))
                        .await
                        .unwrap();
                }
            }

            // Send encrypted leg-A Hello -> receive encrypted Welcome.
            let mut hello_bytes = Vec::new();
            encode_muxed_frame_into(
                CONTROL_STREAM,
                &Frame::Hello {
                    version: 1,
                    caps: 0,
                    client_info: "test-browser-peer",
                },
                &mut hello_bytes,
            )
            .unwrap();
            for dg in peer.send_message_frames(&hello_bytes).unwrap() {
                ws.send(ClientMessage::Binary(send_dg(&dg).into()))
                    .await
                    .unwrap();
            }
            // Receive encrypted server Hello followed by Welcome.
            let ClientMessage::Binary(server_hello_dg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected encrypted server hello datagram");
            };
            let events = peer.receive_datagram_events(&server_hello_dg[7..]).unwrap();
            let Some(PeerEvent::Message(server_hello_wire)) = events.into_iter().next() else {
                panic!("expected decrypted server hello message");
            };
            assert!(matches!(
                decode_muxed_frame(&server_hello_wire).unwrap().frame,
                Frame::Hello { .. }
            ));

            let ClientMessage::Binary(welcome_dg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected encrypted welcome datagram");
            };
            let events = peer.receive_datagram_events(&welcome_dg[7..]).unwrap();
            let Some(PeerEvent::Message(welcome_wire)) = events.into_iter().next() else {
                panic!("expected decrypted welcome message");
            };
            let decoded = decode_muxed_frame(&welcome_wire).unwrap();
            assert!(matches!(decoded.frame, Frame::Welcome { .. }));
        }

        // 3. Replaying the exact same signed lease -> close code 1008.
        {
            let mut ws = connect_ws().await;
            let ClientMessage::Binary(challenge_msg) = ws.next().await.unwrap().unwrap() else {
                panic!("expected challenge");
            };
            let challenge: [u8; 32] = challenge_msg[1..33].try_into().unwrap();
            let sig = signer.sign(&challenge_signing_input(&challenge, &lease_id));
            let mut resp_frame = Vec::with_capacity(3 + signed_lease.len() + 64);
            resp_frame.push(HANDSHAKE_RESPONSE);
            resp_frame.extend_from_slice(&u16::try_from(signed_lease.len()).unwrap().to_be_bytes());
            resp_frame.extend_from_slice(&signed_lease);
            resp_frame.extend_from_slice(sig.as_ref());
            ws.send(ClientMessage::Binary(resp_frame.into()))
                .await
                .unwrap();
            let close = ws.next().await.unwrap().unwrap();
            let ClientMessage::Close(Some(frame)) = close else {
                panic!("expected close 1008 for replayed lease, got {close:?}");
            };
            assert_eq!(frame.code, CloseCode::Policy);
        }

        server.abort();
    }
}
