//! Node-side browser mesh tunnel framing and session authority contract (D163, D422, D427, D432, #580).
//!
//! ## Architecture
//!
//! The machine running the terminal owns its `WireGuard` private key inside the node's single
//! existing `GotaTun` mesh device (`crates/plugins/mesh/src/gotatun_node.rs`), and the coordinator
//! relay forwards opaque `WireGuard` ciphertext only (D427, D432). A browser mesh peer joins the
//! node's existing peer table as one more peer over `relay_path.rs` rather than adding a second
//! `WireGuard` stack to `infraternal-agent`.
//!
//! Decrypted UDP datagrams addressed to [`TUNNEL_PORT`] carry the 8-byte browser-peer segment
//! framing defined in `crates/infraternal-browser-peer` (up to [`MAX_MESSAGE_BYTES`] = 4 MiB,
//! matching [`infraternal_protocol::MAX_FRAME_LEN`]). [`NodeBrowserTunnel`] reassembles inbound
//! segments and encodes outbound segments with zero idle timers.
//!
//! ## Session authority contract (`BrowserSessionAuthority`)
//!
//! Session open, permission enforcement, live revocation, and writer-ID/cursor resume sit behind
//! one small trait, [`BrowserSessionAuthority`], whose real implementation is owned by J1527 and
//! joined only after J1527 merges. Until then, [`RefusingSessionAuthority`] is the fail-closed
//! production default (every attach is refused; there is never a fallback to unchecked access).
//!
//! Contract invariants derived from D427, D432, and D422:
//! 1. **E2EE & local key ownership (D427, D432)**: the node never exports its `WireGuard` private
//!    key; all terminal traffic enters this module already decrypted by the node's local `GotaTun`
//!    device.
//! 2. **Permission & live revocation (D432)**:
//!    - Every attach checks that `account_id` is currently permitted to access `session_id`.
//!    - Sign-out, account removal, or permission removal flips the attachment's `revoked` watch
//!      to `true` immediately when the node is reachable, terminating the attachment without
//!      killing the underlying PTY session.
//!    - If the node is unreachable when revocation is issued, the revocation is queued and
//!      applied immediately on reconnect before any further attachment or input is accepted.
//! 3. **Silent fallback & tab-wake writer resume (D422)**:
//!    - Each attached terminal stream is identified by a `(session_id, writer_id)` pair and a
//!      monotonic acknowledged input byte cursor (`acked_cursor`).
//!    - Switching carriers (mesh <-> server `/v1/ws`) or waking a sleeping tab resumes the same
//!      `writer_id` and returns the node's exact `acked_cursor` so the client retransmits only
//!      unacknowledged bytes and the user never retypes.
//!    - A stale `writer_id` or a regressed cursor (`cursor < acked_cursor`) is refused explicitly.

use infraternal_protocol::MAX_FRAME_LEN;
#[cfg(test)]
use std::collections::HashSet;
#[cfg(test)]
use std::sync::Mutex;
use std::{collections::HashMap, fmt};
use tokio::sync::watch;

/// UDP port carried inside the node's existing `WireGuard` mesh interface for browser peers.
pub const TUNNEL_PORT: u16 = 51_821;

/// Maximum application payload bytes per UDP segment (matches `infraternal-browser-peer`).
pub const MAX_SEGMENT_PAYLOAD: usize = 1_024;

/// Maximum reassembled leg-A message size (4 MiB body + 16-byte mux/length wire prefix).
pub const MAX_MESSAGE_BYTES: usize = MAX_FRAME_LEN + 16;

/// Default aggregate reassembly byte cap shared across all authorized browser peers on one node.
pub const DEFAULT_AGGREGATE_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

/// Segment header length in bytes (`flags[1] | reserved[1] | seq[4] | payload_len[2]`).
const SEGMENT_HEADER_LEN: usize = 8;

/// Segment flag marking the first chunk of a message.
const FLAG_FIRST: u8 = 0x01;

/// Segment flag marking the final chunk of a message.
const FLAG_LAST: u8 = 0x02;

/// Unique identifier for one authenticated account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountId(pub [u8; 16]);

/// Unique identifier for one node-hosted terminal session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 16]);

/// Stable identifier for one logical terminal writer across carrier switches and tab wakes (D422).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WriterId(pub [u8; 16]);

/// Unique identifier for one live attachment to a terminal session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttachmentId(pub u64);

/// Request presented by a browser peer when attaching or resuming a node terminal session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachRequest {
    /// Authenticated account requesting access.
    pub account_id: AccountId,
    /// Target terminal session on this node.
    pub session_id: SessionId,
    /// Logical writer identifier preserved across mesh <-> server fallback and tab sleep/wake.
    pub writer_id: WriterId,
    /// Client's last known acknowledged input cursor (`0` on first attach).
    pub resume_cursor: u64,
}

/// Live attachment lease returned by [`BrowserSessionAuthority::authorize_attach`].
#[derive(Debug)]
pub struct AttachLease {
    /// Unique handle identifying this attachment for cursor updates and detach.
    pub attachment_id: AttachmentId,
    /// Writer identifier bound to this attachment.
    pub writer_id: WriterId,
    /// Authoritative acknowledged input cursor on the node; the client resumes from this offset.
    pub acked_cursor: u64,
    /// Flips to `true` immediately on sign-out, account removal, or permission removal (D432).
    pub revoked: watch::Receiver<bool>,
}

/// Why [`BrowserSessionAuthority`] refused an attach or cursor advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityError {
    /// No node session authority is wired yet; fail closed (never fall back to unchecked access).
    Unavailable,
    /// The account is not permitted to access this terminal session or has been revoked.
    Forbidden,
    /// The requested terminal session does not exist on this node.
    SessionNotFound,
    /// The attachment is no longer active or was revoked.
    AttachmentRevoked,
    /// The caller presented a `writer_id` that does not own the active attachment.
    WriterMismatch,
    /// The caller attempted to move the input cursor backwards or past a gap.
    CursorRegression,
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => formatter.write_str("browser session authority unavailable"),
            Self::Forbidden => formatter.write_str("account not authorized for terminal session"),
            Self::SessionNotFound => formatter.write_str("terminal session not found"),
            Self::AttachmentRevoked => formatter.write_str("terminal attachment revoked"),
            Self::WriterMismatch => formatter.write_str("writer identifier mismatch"),
            Self::CursorRegression => formatter.write_str("input cursor regressed"),
        }
    }
}

impl std::error::Error for AuthorityError {}

/// Single node-side boundary for browser terminal authorization, revocation, and resume.
///
/// The real implementation is provided by J1527 once merged. Production code uses
/// [`RefusingSessionAuthority`] until J1527 is joined so browser mesh terminals fail closed.
pub trait BrowserSessionAuthority: Send + Sync {
    /// Authorize a new attachment or resume an existing writer on `req.session_id`.
    ///
    /// # Errors
    /// Returns [`AuthorityError`] if the authority is unavailable, the account lacks permission,
    /// the session is absent, or the requested `resume_cursor` regresses below the node's
    /// acknowledged cursor for `req.writer_id`.
    fn authorize_attach(&self, req: AttachRequest) -> Result<AttachLease, AuthorityError>;

    /// Record newly acknowledged terminal input bytes for `attachment_id` and `writer_id`.
    ///
    /// Returns the updated authoritative `acked_cursor` on success.
    ///
    /// # Errors
    /// Returns [`AuthorityError::AttachmentRevoked`] if the attachment was detached or revoked,
    /// [`AuthorityError::WriterMismatch`] if `writer_id` does not match the attachment, or
    /// [`AuthorityError::CursorRegression`] if `next_cursor < current_cursor`.
    fn advance_cursor(
        &self,
        attachment_id: AttachmentId,
        writer_id: WriterId,
        next_cursor: u64,
    ) -> Result<u64, AuthorityError>;

    /// Release one attachment while keeping the underlying PTY session and its `acked_cursor`
    /// alive for subsequent carrier fallback or tab wake (D422, D432).
    fn detach(&self, attachment_id: AttachmentId);
}

/// Fail-closed default [`BrowserSessionAuthority`] used until J1527 lands.
///
/// Every attach and cursor update returns [`AuthorityError::Unavailable`]; there is no fallback
/// to unchecked terminal access.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefusingSessionAuthority;

impl BrowserSessionAuthority for RefusingSessionAuthority {
    fn authorize_attach(&self, _req: AttachRequest) -> Result<AttachLease, AuthorityError> {
        Err(AuthorityError::Unavailable)
    }

    fn advance_cursor(
        &self,
        _attachment_id: AttachmentId,
        _writer_id: WriterId,
        _next_cursor: u64,
    ) -> Result<u64, AuthorityError> {
        Err(AuthorityError::Unavailable)
    }

    fn detach(&self, _attachment_id: AttachmentId) {}
}

/// Errors returned by [`NodeBrowserTunnel`] and [`ReassemblyPool`] when framing or reassembling
/// UDP tunnel segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentError {
    /// Segment header was truncated, had non-zero reserved bits, wrong length, or bad sequence.
    Malformed,
    /// Message exceeded [`MAX_MESSAGE_BYTES`].
    MessageTooLarge,
    /// The sender has no admitted [`AttachmentId`] in the authority-gated [`ReassemblyPool`].
    Unauthorized,
    /// Buffering this segment would exceed the node-wide aggregate reassembly byte cap.
    AggregateBudgetExceeded,
}

impl fmt::Display for SegmentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => formatter.write_str("malformed browser tunnel UDP segment"),
            Self::MessageTooLarge => {
                write!(
                    formatter,
                    "message exceeds maximum size of {MAX_MESSAGE_BYTES} bytes"
                )
            }
            Self::Unauthorized => {
                formatter.write_str("browser tunnel segment rejected before attachment authority")
            }
            Self::AggregateBudgetExceeded => {
                formatter.write_str("aggregate browser tunnel reassembly budget exceeded")
            }
        }
    }
}

impl std::error::Error for SegmentError {}

/// Authority-gated, aggregate-bounded UDP segment reassembly pool shared across all browser peers
/// on a node (CE J1689 P1 #5, #580).
///
/// Invariants:
/// 1. No bytes are allocated for an [`AttachmentId`] until [`Self::admit`] registers an authorized
///    attachment from [`BrowserSessionAuthority::authorize_attach`].
/// 2. Partial reassembly buffers across **all** admitted attachments never exceed `max_total_bytes`.
/// 3. Resetting on error, completing a message, or calling [`Self::evict`] frees buffer capacity
///    back to `0` (`Vec::new()`) and releases the bytes from the aggregate budget immediately.
#[derive(Debug)]
pub struct ReassemblyPool {
    max_total_bytes: usize,
    total_bytes: usize,
    tunnels: HashMap<AttachmentId, NodeBrowserTunnel>,
}

impl ReassemblyPool {
    /// Create a reassembly pool with an explicit aggregate byte cap across all admitted peers.
    #[must_use]
    pub fn new(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes,
            total_bytes: 0,
            tunnels: HashMap::new(),
        }
    }

    /// Admit an authorized [`AttachmentId`] so it may allocate reassembly memory within the pool.
    pub fn admit(&mut self, attachment_id: AttachmentId) {
        self.tunnels
            .entry(attachment_id)
            .or_insert_with(NodeBrowserTunnel::new);
    }

    /// Evict an attachment on detach or revocation, freeing its partial buffer and aggregate bytes.
    pub fn evict(&mut self, attachment_id: AttachmentId) {
        if let Some(tunnel) = self.tunnels.remove(&attachment_id) {
            self.total_bytes = self.total_bytes.saturating_sub(tunnel.reassembly_buf.len());
        }
    }

    /// Current aggregate bytes buffered across all admitted attachments.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Feed one decrypted UDP segment for `attachment_id`, enforcing authority first and then the
    /// aggregate byte cap across all senders.
    ///
    /// # Errors
    /// Returns [`SegmentError::Unauthorized`] if `attachment_id` is not admitted,
    /// [`SegmentError::AggregateBudgetExceeded`] if buffering would exceed `max_total_bytes`, or
    /// [`SegmentError::Malformed`] / [`SegmentError::MessageTooLarge`] on framing errors.
    pub fn push_udp_payload(
        &mut self,
        attachment_id: AttachmentId,
        seg: &[u8],
    ) -> Result<Option<Vec<u8>>, SegmentError> {
        let Some(tunnel) = self.tunnels.get_mut(&attachment_id) else {
            return Err(SegmentError::Unauthorized);
        };
        let before = tunnel.reassembly_buf.len();
        if seg.len() < SEGMENT_HEADER_LEN {
            tunnel.reset_reassembly();
            self.total_bytes = self.total_bytes.saturating_sub(before);
            return Err(SegmentError::Malformed);
        }
        let is_first = (seg[0] & FLAG_FIRST) != 0;
        let payload_len = usize::from(u16::from_be_bytes([seg[6], seg[7]]));
        let projected_total = if is_first {
            self.total_bytes
                .saturating_sub(before)
                .saturating_add(payload_len)
        } else {
            self.total_bytes.saturating_add(payload_len)
        };
        if projected_total > self.max_total_bytes {
            tunnel.reset_reassembly();
            self.total_bytes = self.total_bytes.saturating_sub(before);
            return Err(SegmentError::AggregateBudgetExceeded);
        }
        let result = tunnel.receive_udp_payload(seg);
        let after = tunnel.reassembly_buf.len();
        self.total_bytes = self
            .total_bytes
            .saturating_sub(before)
            .saturating_add(after);
        result
    }
}

/// Node-side UDP segment handler riding over the existing `GotaTun` mesh interface.
///
/// Owns no `WireGuard` keys and spawns no timers; it translates between decrypted UDP payloads on
/// [`TUNNEL_PORT`] and complete leg-A frames up to [`MAX_MESSAGE_BYTES`] (4 MiB).
#[derive(Debug, Default)]
pub struct NodeBrowserTunnel {
    reassembly_buf: Vec<u8>,
    expected_seq: Option<u32>,
    active: bool,
    next_tx_seq: u32,
}

impl NodeBrowserTunnel {
    /// Create a fresh UDP segment handler for one browser peer on the node's mesh interface.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reassembly_buf: Vec::new(),
            expected_seq: None,
            active: false,
            next_tx_seq: 0,
        }
    }

    /// Encode one leg-A message (up to 4 MiB) into UDP segment payloads for [`TUNNEL_PORT`].
    ///
    /// # Errors
    /// Returns [`SegmentError::MessageTooLarge`] if `payload` exceeds [`MAX_MESSAGE_BYTES`].
    pub fn encode_message(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, SegmentError> {
        if payload.len() > MAX_MESSAGE_BYTES {
            return Err(SegmentError::MessageTooLarge);
        }
        let chunk_count = payload.len().div_ceil(MAX_SEGMENT_PAYLOAD).max(1);
        let mut out = Vec::with_capacity(chunk_count);
        for idx in 0..chunk_count {
            let start = idx * MAX_SEGMENT_PAYLOAD;
            let end = (start + MAX_SEGMENT_PAYLOAD).min(payload.len());
            let chunk = &payload[start..end];
            let mut flags = 0_u8;
            if idx == 0 {
                flags |= FLAG_FIRST;
            }
            if idx + 1 == chunk_count {
                flags |= FLAG_LAST;
            }
            let seq = self.next_tx_seq;
            self.next_tx_seq = self.next_tx_seq.wrapping_add(1);
            let len_u16 = u16::try_from(chunk.len()).map_err(|_| SegmentError::MessageTooLarge)?;
            let mut seg = Vec::with_capacity(SEGMENT_HEADER_LEN + chunk.len());
            seg.push(flags);
            seg.push(0);
            seg.extend_from_slice(&seq.to_be_bytes());
            seg.extend_from_slice(&len_u16.to_be_bytes());
            seg.extend_from_slice(chunk);
            out.push(seg);
        }
        Ok(out)
    }

    /// Ingest one decrypted UDP payload received on [`TUNNEL_PORT`], returning a complete message
    /// once the final segment arrives.
    ///
    /// # Errors
    /// Returns [`SegmentError::Malformed`] on header or sequence violations, or
    /// [`SegmentError::MessageTooLarge`] if reassembly exceeds [`MAX_MESSAGE_BYTES`].
    pub fn receive_udp_payload(&mut self, seg: &[u8]) -> Result<Option<Vec<u8>>, SegmentError> {
        if seg.len() < SEGMENT_HEADER_LEN {
            self.reset_reassembly();
            return Err(SegmentError::Malformed);
        }
        let flags = seg[0];
        let reserved = seg[1];
        if reserved != 0 || (flags & !(FLAG_FIRST | FLAG_LAST)) != 0 {
            self.reset_reassembly();
            return Err(SegmentError::Malformed);
        }
        let seq = u32::from_be_bytes([seg[2], seg[3], seg[4], seg[5]]);
        let payload_len = usize::from(u16::from_be_bytes([seg[6], seg[7]]));
        if payload_len > MAX_SEGMENT_PAYLOAD || SEGMENT_HEADER_LEN + payload_len != seg.len() {
            self.reset_reassembly();
            return Err(SegmentError::Malformed);
        }
        let payload = &seg[SEGMENT_HEADER_LEN..];
        let is_first = (flags & FLAG_FIRST) != 0;
        let is_last = (flags & FLAG_LAST) != 0;

        if is_first {
            self.reassembly_buf.clear();
            self.active = true;
            self.expected_seq = Some(seq.wrapping_add(1));
        } else {
            if !self.active || self.expected_seq != Some(seq) {
                self.reset_reassembly();
                return Err(SegmentError::Malformed);
            }
            self.expected_seq = Some(seq.wrapping_add(1));
        }

        if self.reassembly_buf.len().saturating_add(payload.len()) > MAX_MESSAGE_BYTES {
            self.reset_reassembly();
            return Err(SegmentError::MessageTooLarge);
        }
        self.reassembly_buf.extend_from_slice(payload);

        if is_last {
            self.active = false;
            self.expected_seq = None;
            return Ok(Some(std::mem::take(&mut self.reassembly_buf)));
        }
        Ok(None)
    }

    /// Clear any partial reassembly state and release its heap capacity immediately.
    pub fn reset_reassembly(&mut self) {
        self.reassembly_buf = Vec::new();
        self.active = false;
        self.expected_seq = None;
    }
}

/// Active attachment record tracked inside [`InMemorySessionAuthority`] (test-only).
#[cfg(test)]
struct ActiveAttachment {
    account_id: AccountId,
    session_id: SessionId,
    writer_id: WriterId,
    revoked_tx: watch::Sender<bool>,
}

/// Internal state for the [`InMemorySessionAuthority`] test double (test-only).
#[cfg(test)]
#[derive(Default)]
struct InMemoryAuthorityState {
    sessions: HashSet<SessionId>,
    grants: HashSet<(AccountId, SessionId)>,
    /// Durable per-`(session_id, writer_id)` acknowledged input cursor preserved across fallback.
    writer_cursors: HashMap<(SessionId, WriterId), u64>,
    attachments: HashMap<AttachmentId, ActiveAttachment>,
    /// Whether the node is currently reachable by the control plane (models D432 offline revoke).
    node_reachable: bool,
    /// Revocations queued while the node was unreachable, applied atomically on reconnect (D432).
    pending_account_revocations: HashSet<AccountId>,
    next_attachment_id: u64,
}

/// In-memory test double implementing the full D422/D427/D432 [`BrowserSessionAuthority`]
/// contract for model tests before J1527 is joined. Excluded from release builds via `#[cfg(test)]`.
#[cfg(test)]
pub(crate) struct InMemorySessionAuthority {
    state: Mutex<InMemoryAuthorityState>,
}

#[cfg(test)]
impl Default for InMemorySessionAuthority {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl InMemorySessionAuthority {
    /// Create a reachable, empty test authority.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(InMemoryAuthorityState {
                node_reachable: true,
                next_attachment_id: 1,
                ..InMemoryAuthorityState::default()
            }),
        }
    }

    /// Register a live PTY session on the node.
    pub fn add_session(&self, session_id: SessionId) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.insert(session_id);
    }

    /// Grant `account_id` permission to attach to `session_id`.
    pub fn grant(&self, account_id: AccountId, session_id: SessionId) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.grants.insert((account_id, session_id));
    }

    /// Toggle whether this node is currently reachable by the coordinator (for D432 tests).
    ///
    /// When transitioning back to reachable (`true`), any queued account revocations are applied
    /// immediately, terminating live attachments for those accounts while leaving PTYs alive.
    pub fn set_reachable(&self, reachable: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.node_reachable = reachable;
        if reachable {
            let pending: Vec<AccountId> = guard.pending_account_revocations.drain().collect();
            for account in pending {
                Self::apply_account_revocation(&mut guard, account);
            }
        }
    }

    /// Revoke all permissions and live attachments for `account_id` (sign-out or account removal).
    ///
    /// If the node is unreachable, the revocation is queued and applied on reconnect per D432.
    pub fn revoke_account(&self, account_id: AccountId) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.node_reachable {
            Self::apply_account_revocation(&mut guard, account_id);
        } else {
            guard.pending_account_revocations.insert(account_id);
        }
    }

    /// Revoke permission for `account_id` on one `session_id`, closing matching live attachments.
    pub fn revoke_permission(&self, account_id: AccountId, session_id: SessionId) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.grants.remove(&(account_id, session_id));
        guard.attachments.retain(|_, att| {
            if att.account_id == account_id && att.session_id == session_id {
                att.revoked_tx.send_replace(true);
                false
            } else {
                true
            }
        });
    }

    /// Check whether `session_id` PTY is still alive on the node.
    #[must_use]
    pub fn session_alive(&self, session_id: SessionId) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.contains(&session_id)
    }

    /// Apply an account-wide revocation immediately to `guard`.
    fn apply_account_revocation(guard: &mut InMemoryAuthorityState, account_id: AccountId) {
        guard.grants.retain(|(acc, _)| *acc != account_id);
        guard.attachments.retain(|_, att| {
            if att.account_id == account_id {
                att.revoked_tx.send_replace(true);
                false
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
impl BrowserSessionAuthority for InMemorySessionAuthority {
    fn authorize_attach(&self, req: AttachRequest) -> Result<AttachLease, AuthorityError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.sessions.contains(&req.session_id) {
            return Err(AuthorityError::SessionNotFound);
        }
        if !guard.grants.contains(&(req.account_id, req.session_id)) {
            return Err(AuthorityError::Forbidden);
        }

        // Preserve the writer's monotonic acknowledged input cursor across fallback, tab wake, and
        // lost Ack frames: if the client missed an Ack (`resume_cursor <= current_cursor`), resume
        // cleanly at `current_cursor` so the client trims already-acked bytes; refuse only if the
        // client claims a cursor past what the node ever acknowledged.
        let cursor_key = (req.session_id, req.writer_id);
        let current_cursor = *guard.writer_cursors.get(&cursor_key).unwrap_or(&0);
        if req.resume_cursor > current_cursor {
            return Err(AuthorityError::CursorRegression);
        }
        let acked_cursor = current_cursor;
        guard
            .writer_cursors
            .entry(cursor_key)
            .or_insert(acked_cursor);

        // Supersede any previous attachment held by the same `(session_id, writer_id)` so carrier
        // fallback or tab wake cleanly hands over the single active writer slot.
        guard.attachments.retain(|_, att| {
            if att.session_id == req.session_id && att.writer_id == req.writer_id {
                att.revoked_tx.send_replace(true);
                false
            } else {
                true
            }
        });

        let attachment_id = AttachmentId(guard.next_attachment_id);
        guard.next_attachment_id = guard.next_attachment_id.saturating_add(1);
        let (revoked_tx, revoked_rx) = watch::channel(false);
        guard.attachments.insert(
            attachment_id,
            ActiveAttachment {
                account_id: req.account_id,
                session_id: req.session_id,
                writer_id: req.writer_id,
                revoked_tx,
            },
        );
        Ok(AttachLease {
            attachment_id,
            writer_id: req.writer_id,
            acked_cursor,
            revoked: revoked_rx,
        })
    }

    fn advance_cursor(
        &self,
        attachment_id: AttachmentId,
        writer_id: WriterId,
        next_cursor: u64,
    ) -> Result<u64, AuthorityError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(att) = guard.attachments.get(&attachment_id) else {
            return Err(AuthorityError::AttachmentRevoked);
        };
        if att.writer_id != writer_id {
            return Err(AuthorityError::WriterMismatch);
        }
        let cursor_key = (att.session_id, writer_id);
        let current = *guard.writer_cursors.get(&cursor_key).unwrap_or(&0);
        if next_cursor < current {
            return Err(AuthorityError::CursorRegression);
        }
        guard.writer_cursors.insert(cursor_key, next_cursor);
        Ok(next_cursor)
    }

    fn detach(&self, attachment_id: AttachmentId) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.attachments.remove(&attachment_id);
    }
}

/// Model tests for writer ID/cursor resume (D422), live & offline revocation (D432),
/// fail-closed default authority, and node-side 4 MiB UDP segment handling (#580).
#[cfg(test)]
mod tests {
    use super::*;

    /// Model test (written first per orchestrator review guidance): verifies writer ID and
    /// monotonic acknowledged cursor across initial attach, mesh -> `/v1/ws` silent fallback,
    /// tab sleep/wake resume, stale-writer rejection, and cursor regression refusal (D422).
    #[test]
    fn writer_id_and_cursor_resume_model_across_fallback_and_tab_wake() {
        let authority = InMemorySessionAuthority::new();
        let account = AccountId([0x10; 16]);
        let session = SessionId([0x20; 16]);
        let writer = WriterId([0x30; 16]);
        let other_writer = WriterId([0x31; 16]);

        authority.add_session(session);
        authority.grant(account, session);

        // 1. Initial attach over mesh carrier starts at cursor 0.
        let mesh_lease = authority
            .authorize_attach(AttachRequest {
                account_id: account,
                session_id: session,
                writer_id: writer,
                resume_cursor: 0,
            })
            .expect("initial mesh attach");
        assert_eq!(mesh_lease.acked_cursor, 0);
        assert!(!*mesh_lease.revoked.borrow());

        // User types 128 bytes; node acknowledges up to byte 128.
        let ack = authority
            .advance_cursor(mesh_lease.attachment_id, writer, 128)
            .expect("advance cursor to 128");
        assert_eq!(ack, 128);

        // Wrong writer ID on the live attachment is refused explicitly.
        assert_eq!(
            authority.advance_cursor(mesh_lease.attachment_id, other_writer, 130),
            Err(AuthorityError::WriterMismatch)
        );
        // Cursor regression is refused explicitly.
        assert_eq!(
            authority.advance_cursor(mesh_lease.attachment_id, writer, 127),
            Err(AuthorityError::CursorRegression)
        );

        // 2. Mesh carrier drops mid-typing; browser falls back silently to `/v1/ws` with the same
        // writer_id and last known cursor 128. The superseded mesh attachment is revoked and the
        // fallback attachment resumes at exact acked_cursor 128 without losing buffered keystrokes.
        let fallback_lease = authority
            .authorize_attach(AttachRequest {
                account_id: account,
                session_id: session,
                writer_id: writer,
                resume_cursor: 128,
            })
            .expect("silent fallback attach");
        assert_eq!(fallback_lease.acked_cursor, 128);
        assert!(
            *mesh_lease.revoked.borrow(),
            "old mesh attachment must be superseded on fallback"
        );
        assert_eq!(
            authority.advance_cursor(mesh_lease.attachment_id, writer, 140),
            Err(AuthorityError::AttachmentRevoked)
        );

        // Fallback flushes 64 more bytes (cursor -> 192).
        assert_eq!(
            authority
                .advance_cursor(fallback_lease.attachment_id, writer, 192)
                .expect("advance cursor on fallback"),
            192
        );

        // 3. Tab hides (detaches cleanly); PTY and cursor stay alive.
        authority.detach(fallback_lease.attachment_id);
        assert!(authority.session_alive(session));

        // 4. Tab wakes after a lost Ack (client only saw cursor 100 while node acked 192):
        // resumes cleanly and returns authoritative acked_cursor 192 so client drops already-acked bytes.
        let lost_ack_wake = authority
            .authorize_attach(AttachRequest {
                account_id: account,
                session_id: session,
                writer_id: writer,
                resume_cursor: 100,
            })
            .expect("lost Ack must resume at authoritative node cursor");
        assert_eq!(lost_ack_wake.writer_id, writer);
        assert_eq!(lost_ack_wake.acked_cursor, 192);

        // 5. Claiming a cursor past what the node ever acknowledged (999 > 192) is refused.
        assert_eq!(
            authority
                .authorize_attach(AttachRequest {
                    account_id: account,
                    session_id: session,
                    writer_id: writer,
                    resume_cursor: 999,
                })
                .err(),
            Some(AuthorityError::CursorRegression)
        );
    }

    /// Verify live revocation terminates admitted attachments immediately while keeping the PTY
    /// alive, and offline revocations apply atomically when the node reconnects (D432).
    #[test]
    fn live_revocation_and_offline_revocation_d432_contract() {
        let authority = InMemorySessionAuthority::new();
        let account = AccountId([0x41; 16]);
        let session = SessionId([0x42; 16]);
        let writer = WriterId([0x43; 16]);

        authority.add_session(session);
        authority.grant(account, session);

        let lease = authority
            .authorize_attach(AttachRequest {
                account_id: account,
                session_id: session,
                writer_id: writer,
                resume_cursor: 0,
            })
            .expect("attach");

        // Permission removal while reachable immediately revokes the live attachment, keeping PTY.
        authority.revoke_permission(account, session);
        assert!(*lease.revoked.borrow());
        assert!(authority.session_alive(session));
        assert_eq!(
            authority.advance_cursor(lease.attachment_id, writer, 10),
            Err(AuthorityError::AttachmentRevoked)
        );

        // Re-grant, re-attach, then partition the node before account removal (D432 offline case).
        authority.grant(account, session);
        let offline_lease = authority
            .authorize_attach(AttachRequest {
                account_id: account,
                session_id: session,
                writer_id: writer,
                resume_cursor: 0,
            })
            .expect("re-attach");
        authority.set_reachable(false);
        authority.revoke_account(account);
        // While partitioned, the node has not yet received the revocation.
        assert!(!*offline_lease.revoked.borrow());

        // The moment the node reconnects, the queued revocation fires and blocks further attaches.
        authority.set_reachable(true);
        assert!(*offline_lease.revoked.borrow());
        assert!(authority.session_alive(session));
        assert_eq!(
            authority
                .authorize_attach(AttachRequest {
                    account_id: account,
                    session_id: session,
                    writer_id: writer,
                    resume_cursor: 0,
                })
                .err(),
            Some(AuthorityError::Forbidden)
        );
    }

    /// Verify the production default authority fails closed until J1527 is joined.
    #[test]
    fn refusing_authority_is_fail_closed() {
        let authority = RefusingSessionAuthority;
        let req = AttachRequest {
            account_id: AccountId([1; 16]),
            session_id: SessionId([2; 16]),
            writer_id: WriterId([3; 16]),
            resume_cursor: 0,
        };
        assert_eq!(
            authority.authorize_attach(req).err(),
            Some(AuthorityError::Unavailable)
        );
        assert_eq!(
            authority.advance_cursor(AttachmentId(1), WriterId([3; 16]), 1),
            Err(AuthorityError::Unavailable)
        );
    }

    /// Verify `NodeBrowserTunnel` round-trips 4 MiB messages over UDP segments with zero second
    /// `WireGuard` stack and rejects messages larger than 4 MiB.
    #[test]
    fn node_browser_tunnel_reuses_udp_segments_without_second_wireguard_stack() {
        let mut sender = NodeBrowserTunnel::new();
        let mut receiver = NodeBrowserTunnel::new();

        let payload: Vec<u8> = (0..MAX_MESSAGE_BYTES)
            .map(|idx| u8::try_from(idx % 251).unwrap())
            .collect();
        let segments = sender.encode_message(&payload).expect("encode 4 MiB");
        assert_eq!(segments.len(), MAX_MESSAGE_BYTES / MAX_SEGMENT_PAYLOAD);

        let mut completed = None;
        for seg in &segments {
            if let Some(msg) = receiver.receive_udp_payload(seg).expect("recv seg") {
                assert!(completed.is_none());
                completed = Some(msg);
            }
        }
        assert_eq!(completed.as_deref(), Some(payload.as_slice()));

        let oversized = vec![0_u8; MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            sender.encode_message(&oversized),
            Err(SegmentError::MessageTooLarge)
        );
    }

    /// Verify `ReassemblyPool` rejects unauthorized senders before allocating, enforces one
    /// aggregate byte cap across all senders, and frees memory immediately on error or evict.
    #[test]
    fn reassembly_pool_enforces_authority_and_aggregate_budget_across_senders() {
        let mut pool = ReassemblyPool::new(2_048);
        let mut encoder_a = NodeBrowserTunnel::new();
        let mut encoder_b = NodeBrowserTunnel::new();
        let segs_a = encoder_a.encode_message(&[0x11; 1_536]).unwrap();
        let segs_b = encoder_b.encode_message(&[0x22; 1_536]).unwrap();

        let att_a = AttachmentId(1);
        let att_b = AttachmentId(2);

        // Unauthorized attachment allocates zero bytes.
        assert_eq!(
            pool.push_udp_payload(att_a, &segs_a[0]),
            Err(SegmentError::Unauthorized)
        );
        assert_eq!(pool.buffered_bytes(), 0);

        // Admit both attachments; first segment of A (1,024 B) + first segment of B (1,024 B)
        // fills the 2,048 B aggregate cap exactly.
        pool.admit(att_a);
        pool.admit(att_b);
        assert_eq!(pool.push_udp_payload(att_a, &segs_a[0]), Ok(None));
        assert_eq!(pool.push_udp_payload(att_b, &segs_b[0]), Ok(None));
        assert_eq!(pool.buffered_bytes(), 2_048);

        // Next segment from B (512 B) would exceed the 2,048 B aggregate cap -> refused and
        // B's partial buffer is freed immediately (releasing 1,024 B back to the pool).
        assert_eq!(
            pool.push_udp_payload(att_b, &segs_b[1]),
            Err(SegmentError::AggregateBudgetExceeded)
        );
        assert_eq!(pool.buffered_bytes(), 1_024);

        // Now A has room to finish its message and release its bytes too.
        assert_eq!(
            pool.push_udp_payload(att_a, &segs_a[1]),
            Ok(Some(vec![0x11; 1_536]))
        );
        assert_eq!(pool.buffered_bytes(), 0);

        // Evicting a partially buffered attachment frees its aggregate bytes immediately.
        assert_eq!(pool.push_udp_payload(att_b, &segs_b[0]), Ok(None));
        assert_eq!(pool.buffered_bytes(), 1_024);
        pool.evict(att_b);
        assert_eq!(pool.buffered_bytes(), 0);
    }
}
