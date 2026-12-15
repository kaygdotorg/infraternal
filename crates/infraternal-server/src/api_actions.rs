//! Authenticates API-key action calls and applies the explicit scope boundary [16][202][303].

use crate::{
    action_authority::{ACTION_LIMIT, Caller, Gate},
    auth::{
        Auth,
        keys::{self, KeyActor},
        reviews::{REVIEW_TOKEN_SECONDS, ReviewRefusal, Reviews},
    },
    remote_removal::Removal,
    websocket::WebSocketState,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use bytes::Bytes;
use infraternal_plugin_api::{
    ActionDef, DryRun, Effect, Operation, SocketHost,
    authority::{ActionCall, Admission, ChallengeEvent, Refusal, SURFACE_HEADER, Surface},
};
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::Mutex;
use uuid::Uuid;

/// The one action catalogue for every adapter: core server actions, server-side socket
/// plugins (host inventory, canvas, ...) and the infraternal agent's compiled descriptors.
fn shared_action(state: &WebSocketState, action_id: &str) -> Option<ActionDef> {
    #[cfg(feature = "mesh")]
    if action_id == crate::logs_access::SEARCH.id {
        return Some(crate::logs_access::SEARCH);
    }
    infraternal_plugin_api::CORE_API_ACTIONS
        .iter()
        .chain(infraternal_plugin_api::KEY_ACTIONS)
        .find(|action| action.id == action_id)
        .copied()
        .or_else(|| state.plugins.action(action_id))
        .or_else(|| state.action(action_id))
}

/// A key may initiate this approved mutation only through the named review flow.
fn key_may_request(action: &ActionDef) -> bool {
    action.key_callable() || action.id == infraternal_plugin_remote::REMOVE.id
}

/// Accept one bearer value from Authorization only; duplicate headers fail closed.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty()
        || token.trim() != token
        || token
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return None;
    }
    Some(token)
}

/// Cookie-bearing requests are not part of this bearer-only API surface.
fn bearer_only(headers: &HeaderMap) -> Option<&str> {
    if headers.contains_key(header::COOKIE) {
        return None;
    }
    bearer_token(headers)
}

/// Audit rows, and the one-way ids of revoked or expired keys they name, are kept for 90
/// days.
///
/// Invariant (J154 P2-1): a row for a changing action or a denial is never evicted before
/// then, whatever any key does afterwards. Reads (`Effect::Read`) are therefore not one row
/// per call: they are counted in `api_read_audit`, one row per key, action and minute, and
/// only that table has a row cap. Changing rows stay bounded by the per-key rate limit
/// (at most 30 a minute per key) times the 90 days; denials by one a minute per key. Governed
/// actions keep the same rules in their own table ([`crate::action_authority`]).
pub(crate) use crate::action_authority::AUDIT_RETENTION_SECONDS;
const READ_AUDIT_MAX_ROWS: i64 = 100_000;
/// No key action stays open this long: HTTP actions time out after 15 s, the bootstrap
/// stream finishes its row as soon as the batch starts, and a removal request expires after
/// 300 s. A row still `pending` after this never finished (an unpolled removal, or a server
/// restart mid-action) and is resolved as an expired denial.
const PENDING_AUDIT_SECONDS: i64 = 3600;
/// Retention runs at most this often, piggybacked on an audit write; there is no idle task.
const PRUNE_INTERVAL_SECONDS: i64 = 3600;

/// Apply the audit retention bound, expire never-finished rows, and drop old key records.
pub(crate) async fn prune_audit(pool: &SqlitePool, now: i64) -> Result<(), sqlx::Error> {
    let cutoff = now.saturating_sub(AUDIT_RETENTION_SECONDS);
    let mut tx = infraternal_plugin_api::storage::begin_immediate(pool).await?;
    sqlx::query("UPDATE api_action_audit SET state='denied',result='expired',completed_at=? WHERE state='pending' AND occurred_at<?")
        .bind(now)
        .bind(now.saturating_sub(PENDING_AUDIT_SECONDS))
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM api_action_audit WHERE occurred_at<?")
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM api_read_audit WHERE minute<?")
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
    // Only read summaries are capped; the oldest minutes go first.
    sqlx::query("DELETE FROM api_read_audit WHERE minute<=(SELECT minute FROM api_read_audit ORDER BY minute DESC LIMIT 1 OFFSET ?)")
        .bind(READ_AUDIT_MAX_ROWS)
        .execute(&mut *tx)
        .await?;
    // Legacy dead rows hold their revocation time in `expires_at`; old hashes can now go.
    sqlx::query("DELETE FROM api_keys WHERE dead=1 AND expires_at<?")
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Calls per key per minute, shared by the HTTP route and the bootstrap stream.
const KEY_CALLS_PER_WINDOW: u16 = 30;
/// Calls per minute shared by every bearer that names no stored key. These are refused from
/// a read, never take the writer and write no audit row; the bucket only bounds that read load.
const UNKNOWN_CALLS_PER_WINDOW: u16 = 60;
/// How long a key hash may identify a private action bucket after its database row is gone.
const RATE_LIMIT_WINDOW_SECONDS: i64 = 60;

/// Fixed one-minute window. A backward clock jump cannot give a key extra attempts.
#[derive(Debug, Default)]
struct RateLimit {
    start: i64,
    used: u16,
    /// One `denied` audit row per key per window, whatever the number of refusals.
    denial_audited: bool,
}

impl RateLimit {
    /// Allow a call while this fixed window has capacity.
    fn admit(&mut self, now: i64, max_calls: u16) -> bool {
        if self.used == 0 {
            self.start = now;
        } else if now >= self.start.saturating_add(RATE_LIMIT_WINDOW_SECONDS) {
            self.start = now;
            self.used = 0;
            self.denial_audited = false;
        } else if now < self.start {
            return false;
        }
        if self.used >= max_calls {
            return false;
        }
        self.used += 1;
        true
    }

    fn first_denial(&mut self) -> bool {
        !std::mem::replace(&mut self.denial_audited, true)
    }

    /// Return whether this bucket has passed its one-minute window.
    fn stale(&self, now: i64) -> bool {
        self.used == 0 || now >= self.start.saturating_add(RATE_LIMIT_WINDOW_SECONDS)
    }
}

impl ReviewRefusal {
    /// A stable refusal code for the client and the protected audit.
    fn code(&self) -> &'static str {
        match self {
            Self::Required => "review_required",
            Self::Invalid => "review_invalid",
        }
    }

    /// Tell the client how to review the action again.
    fn message(&self) -> &'static str {
        match self {
            Self::Required => {
                "Run this action with dry_run true first, then send its review_token with dry_run false."
            }
            Self::Invalid => {
                "The review_token is expired, already used, or for another key, action or input. Run the dry run again."
            }
        }
    }
}

/// What a `DryRun::Required` call asks for, once its review fields are taken out of the input.
enum ReviewStep {
    /// A dry run: on success the response gets a token bound to `binding`.
    DryRun { binding: String },
    /// A real call whose token was valid and is now spent.
    Reviewed,
}

/// Split a destructive call's input into its parameters and its review fields.
///
/// `binding` is the input without `dry_run` and `review_token`, serialized with sorted keys
/// (`serde_json`'s default map), so the same parameters always give the same text. For host
/// removal that is the host id; the uninstall choice is fixed by D334, so it cannot differ
/// between the review and the removal.
fn review_fields(input: &mut Value) -> Result<(bool, Option<String>, String), StatusCode> {
    let fields = input.as_object_mut().ok_or(StatusCode::BAD_REQUEST)?;
    let token = match fields.remove("review_token") {
        None => None,
        Some(Value::String(token)) if !token.is_empty() && token.len() <= 128 => Some(token),
        Some(_) => return Err(StatusCode::BAD_REQUEST),
    };
    let dry_run = fields
        .get("dry_run")
        .and_then(Value::as_bool)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut parameters = fields.clone();
    parameters.remove("dry_run");
    let binding = serde_json::to_string(&parameters).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((dry_run, token, binding))
}

/// Per-process action limits. Key buckets use only bearer hashes, never bearer text.
#[derive(Default)]
struct Limits {
    /// Stored keys and recently ended keys keep their own bucket for the current window.
    keys: HashMap<String, RateLimit>,
    unknown: RateLimit,
}

impl Limits {
    /// Drop stale hashes when another request arrives, without an idle timer or wakeup.
    fn prune_stale_keys(&mut self, now: i64) {
        self.keys.retain(|_, limit| !limit.stale(now));
    }

    /// Charge a key found in storage, keeping the map bounded to 4096 active windows.
    fn admit_stored_key(&mut self, key_hash: &str, now: i64) -> bool {
        self.prune_stale_keys(now);
        if self.keys.len() >= 4096 && !self.keys.contains_key(key_hash) {
            return false;
        }
        self.keys
            .entry(key_hash.to_owned())
            .or_default()
            .admit(now, KEY_CALLS_PER_WINDOW)
    }

    /// Charge a missing key to its recent private bucket, or to the shared unknown bucket.
    /// The private hash expires with its one-minute window after the database row is removed.
    fn admit_missing_key(&mut self, key_hash: &str, now: i64) -> bool {
        self.prune_stale_keys(now);
        if let Some(limit) = self.keys.get_mut(key_hash) {
            limit.admit(now, KEY_CALLS_PER_WINDOW)
        } else {
            self.unknown.admit(now, UNKNOWN_CALLS_PER_WINDOW)
        }
    }
}

/// Safe identity for audit rows. The bearer value is never retained in the request state.
#[derive(Clone)]
pub(crate) struct AuthorizedKey {
    pub(crate) key_id: String,
    pub(crate) person_id: String,
    pub(crate) device: String,
}

/// A stored, live-looking key that passed the per-key limit but has not yet been
/// authorized for any scope.
pub(crate) struct AdmittedKey {
    key_id: String,
    person_id: String,
}

/// A stored key that passed the per-key limit, with what its row says about its end.
pub(crate) struct ChargedKey {
    key: AdmittedKey,
    /// `None` while the key looks live; otherwise whether it is already marked ended.
    ended: Option<bool>,
}

/// Shared by HTTP actions and the existing bootstrap WebSocket action.
#[derive(Clone)]
pub(crate) struct ActionGuard {
    auth: Auth,
    pool: SqlitePool,
    limits: Arc<Mutex<Limits>>,
    reviews: Arc<Mutex<Reviews>>,
    last_prune: Arc<std::sync::atomic::AtomicI64>,
}

impl ActionGuard {
    pub(crate) fn new(auth: Auth, pool: SqlitePool) -> Self {
        Self {
            auth,
            pool,
            limits: Arc::default(),
            reviews: Arc::default(),
            last_prune: Arc::new(std::sync::atomic::AtomicI64::new(i64::MIN)),
        }
    }

    /// Classify a `DryRun::Required` call and, for a real call, spend its review token.
    async fn review_step(
        &self,
        identity: &AuthorizedKey,
        action: &ActionDef,
        input: &mut Value,
        now: i64,
    ) -> Result<Result<ReviewStep, ReviewRefusal>, StatusCode> {
        let (dry_run, token, binding) = review_fields(input)?;
        if dry_run {
            // A dry run never spends a token; carrying one is a confused caller.
            return if token.is_some() {
                Err(StatusCode::BAD_REQUEST)
            } else {
                Ok(Ok(ReviewStep::DryRun { binding }))
            };
        }
        let Some(token) = token else {
            return Ok(Err(ReviewRefusal::Required));
        };
        Ok(self
            .reviews
            .lock()
            .await
            .spend(&token, &identity.key_id, action.id, &binding, now)
            .map(|()| ReviewStep::Reviewed))
    }

    /// Issue the review token for a dry run that succeeded.
    async fn issue_review(
        &self,
        identity: &AuthorizedKey,
        action: &ActionDef,
        binding: String,
        now: i64,
    ) -> Option<String> {
        self.reviews
            .lock()
            .await
            .issue(&identity.key_id, action.id, binding, now)
    }

    /// Identify the bearer and charge its rate limit before any authorization work.
    ///
    /// Order (J137 P2-1): one read classifies the bearer. An unknown bearer is charged to a
    /// shared bucket and refused without the writer or an audit row. A stored key is charged
    /// to its own limit next, and only then does a revoked or expired key get refused. All
    /// refusals of one key share at most one `denied` row per window. `action_id` names the
    /// requested action for that row; callers pass a catalogue id, never caller text.
    pub(crate) async fn admit_token(
        &self,
        token: &str,
        action_id: &'static str,
    ) -> Result<AdmittedKey, StatusCode> {
        let ChargedKey { key, ended } = self.charge_token(token, action_id).await?;
        if ended.is_some() {
            let now =
                crate::runtime::unix_seconds().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            // Expired keys and legacy revoked rows both move to secret-free history on refusal.
            let _ = self.auth.api_authorize_key_hash(&key.key_id, "").await;
            self.audit_denied(&key.key_id, &key.person_id, action_id, now)
                .await;
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(key)
    }

    /// Name the stored key a bearer presents and charge its rate limit, without judging whether
    /// it is still live. A governed action leaves that to the authority check, which refuses and
    /// records an ended key like any other refusal (D318, #686).
    pub(crate) async fn charge_token(
        &self,
        token: &str,
        action_id: &'static str,
    ) -> Result<ChargedKey, StatusCode> {
        let key_id = crate::auth::hash(token);
        let now = crate::runtime::unix_seconds().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let row: Option<(String, bool, i64)> =
            sqlx::query_as("SELECT user_id,dead,expires_at FROM api_keys WHERE token_hash=?")
                .bind(&key_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let Some((person_id, dead, expires_at)) = row else {
            let admitted = self.limits.lock().await.admit_missing_key(&key_id, now);
            return Err(if admitted {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::TOO_MANY_REQUESTS
            });
        };
        if !self.admit(&key_id, now).await {
            self.audit_denied(&key_id, &person_id, action_id, now).await;
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(ChargedKey {
            key: AdmittedKey { key_id, person_id },
            // Whether the key has ended and, if so, whether that is already on record.
            ended: (dead || expires_at <= now).then_some(dead),
        })
    }

    /// Authorize an admitted key for one key-callable action's scope through J90.
    pub(crate) async fn authorize_admitted(
        &self,
        admitted: AdmittedKey,
        action: &ActionDef,
    ) -> Result<AuthorizedKey, StatusCode> {
        if !key_may_request(action) {
            return Err(StatusCode::NOT_FOUND);
        }
        let scope = action.api_scope.ok_or(StatusCode::NOT_FOUND)?;
        let AdmittedKey { key_id, person_id } = admitted;
        match self.auth.api_authorize_context(&key_id, scope).await {
            Ok((person, device)) if person == person_id => Ok(AuthorizedKey {
                key_id,
                person_id,
                device,
            }),
            _ => {
                let now =
                    crate::runtime::unix_seconds().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                self.audit_denied(&key_id, &person_id, action.id, now).await;
                Err(StatusCode::FORBIDDEN)
            }
        }
    }

    /// Check the API key's current liveness and the scope required by one known action.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn authorize_token(
        &self,
        token: &str,
        action: &ActionDef,
    ) -> Result<AuthorizedKey, StatusCode> {
        let admitted = self.admit_token(token, action.id).await?;
        self.authorize_admitted(admitted, action).await
    }

    /// Recheck the same key id, person and action scope without retaining the bearer value.
    pub(crate) async fn identity_is_live(&self, identity: &AuthorizedKey, scope: &str) -> bool {
        self.auth
            .api_authorize_key_hash(&identity.key_id, scope)
            .await
            .is_ok_and(|person_id| person_id == identity.person_id)
    }

    /// Charge an already authenticated streaming caller the same per-key limit as a one-shot
    /// request, then revalidate it against this message's own action scope.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn authorize_identity(
        &self,
        identity: &AuthorizedKey,
        action: &ActionDef,
    ) -> Result<i64, StatusCode> {
        let scope = action.api_scope.ok_or(StatusCode::NOT_FOUND)?;
        let now = crate::runtime::unix_seconds().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !self.admit(&identity.key_id, now).await {
            self.audit_denied(&identity.key_id, &identity.person_id, action.id, now)
                .await;
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if !self.identity_is_live(identity, scope).await {
            self.audit_denied(&identity.key_id, &identity.person_id, action.id, now)
                .await;
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(now)
    }

    /// Record a key action without payloads or plaintext credentials.
    pub(crate) async fn begin_audit(
        &self,
        identity: &AuthorizedKey,
        action_id: &str,
        target_id: Option<&str>,
        now: i64,
    ) -> Result<i64, StatusCode> {
        self.insert_audit(
            &identity.key_id,
            &identity.person_id,
            action_id,
            target_id,
            "pending",
            now,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    pub(crate) async fn finish_audit(
        &self,
        audit_id: i64,
        state: &'static str,
        result: Option<&'static str>,
        now: i64,
    ) -> Result<(), StatusCode> {
        sqlx::query("UPDATE api_action_audit SET state=?,completed_at=?,result=? WHERE id=? AND state='pending'")
            .bind(state)
            .bind(now)
            .bind(result)
            .bind(audit_id)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Count one finished read in its key's summary row for this minute (J154 P2-1). Reads
    /// change nothing, so a failed count withholds the answer instead of blocking the call
    /// up front: the caller turns an error here into 503.
    pub(crate) async fn record_read(
        &self,
        identity: &AuthorizedKey,
        action_id: &str,
        ok: bool,
        now: i64,
    ) -> Result<(), StatusCode> {
        let minute = now - now.rem_euclid(60);
        sqlx::query("INSERT INTO api_read_audit(key_id,person_id,action_id,minute,calls,failed) VALUES(?,?,?,?,1,?) ON CONFLICT(key_id,action_id,minute) DO UPDATE SET calls=calls+1,failed=failed+excluded.failed")
            .bind(&identity.key_id)
            .bind(&identity.person_id)
            .bind(action_id)
            .bind(minute)
            .bind(i64::from(!ok))
            .execute(&self.pool)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.prune_if_due(now).await;
        Ok(())
    }

    /// Charge a stored key hash against its private action window.
    async fn admit(&self, key_id: &str, now: i64) -> bool {
        self.limits.lock().await.admit_stored_key(key_id, now)
    }

    /// Write one `denied` row for a stored key in the current window. The first expiry or
    /// revocation refusal keeps owner attribution; later bearer uses are unknown after its verifier
    /// has moved out of the key table.
    async fn audit_denied(&self, key_id: &str, person_id: &str, action_id: &str, now: i64) {
        let first = self
            .limits
            .lock()
            .await
            .keys
            .get_mut(key_id)
            .is_some_and(RateLimit::first_denial);
        if first {
            let _ = self
                .insert_audit(key_id, person_id, action_id, None, "denied", now)
                .await;
        }
    }

    async fn insert_audit(
        &self,
        key_id: &str,
        person_id: &str,
        action_id: &str,
        target_id: Option<&str>,
        state: &'static str,
        now: i64,
    ) -> Result<i64, sqlx::Error> {
        let id = sqlx::query_scalar("INSERT INTO api_action_audit(key_id,person_id,action_id,target_id,state,occurred_at) VALUES(?,?,?,?,?,?) RETURNING id")
            .bind(key_id)
            .bind(person_id)
            .bind(action_id)
            .bind(target_id)
            .bind(state)
            .bind(now)
            .fetch_one(&self.pool)
            .await?;
        self.prune_if_due(now).await;
        Ok(id)
    }

    /// One caller per interval wins the swap and prunes; a failed prune retries next interval.
    async fn prune_if_due(&self, now: i64) {
        use std::sync::atomic::Ordering;
        let last = self.last_prune.load(Ordering::Acquire);
        if now < last.saturating_add(PRUNE_INTERVAL_SECONDS)
            || self
                .last_prune
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return;
        }
        let _ = prune_audit(&self.pool, now).await;
    }
}

/// Plugin handlers see the authenticated key identity, never its bearer plaintext or tap authority.
struct ApiActionHost {
    guard: ActionGuard,
    state: WebSocketState,
    identity: AuthorizedKey,
    scope: &'static str,
}

impl ApiActionHost {
    async fn key_is_live(&self) -> bool {
        self.guard
            .identity_is_live(&self.identity, self.scope)
            .await
    }
}

impl SocketHost for ApiActionHost {
    fn user_id(&self) -> &str {
        &self.identity.person_id
    }

    fn node_action_declared(&self, action_id: &str) -> bool {
        self.state.action(action_id).is_some()
    }

    fn token_hash(&self) -> &str {
        &self.identity.key_id
    }

    fn device_label(&self) -> Option<&str> {
        Some(&self.identity.device)
    }

    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        Box::pin(async move {
            if !self.key_is_live().await {
                return Err(());
            }
            let result = operation.await;
            if !self.key_is_live().await {
                return Err(());
            }
            result
        })
    }

    fn fresh(&self, _: i64) -> Operation<'_, bool> {
        Box::pin(async { false })
    }

    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async move { self.key_is_live().await })
    }

    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
}

struct PluginActionResult {
    ok: bool,
    value: Value,
}

/// A key's call to a governed action. The plugin worker asks this host to admit it, so the one
/// authority check judges the key's liveness, scope and grant and writes the single audit entry.
struct GovernedKeyHost {
    state: WebSocketState,
    gate: Gate,
    person_id: String,
    key_id: String,
}

impl SocketHost for GovernedKeyHost {
    fn user_id(&self) -> &str {
        &self.person_id
    }

    fn node_action_declared(&self, action_id: &str) -> bool {
        self.state.action(action_id).is_some()
    }

    fn token_hash(&self) -> &str {
        &self.key_id
    }

    /// The check inside the handler is the authority; the worker only carries the call.
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }

    fn fresh(&self, _: i64) -> Operation<'_, bool> {
        Box::pin(async { false })
    }

    /// A refusal is an answer too: it must reach the caller.
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }

    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { false })
    }

    fn admit<'a>(
        &'a self,
        call: &'a ActionCall<'_>,
    ) -> Operation<'a, Result<Arc<dyn Admission>, Refusal>> {
        Box::pin(self.gate.admit(call))
    }
}

/// The actions whose authority and audit belong to the single check (D318, #686): the update
/// actions and the publish node assignment.
fn is_governed(action_id: &str) -> bool {
    #[cfg(feature = "release")]
    if crate::release_control::is_update_action(action_id).is_some() {
        return true;
    }
    #[cfg(feature = "mesh")]
    if infraternal_plugin_mesh::descriptor::PUBLISH_ACTIONS
        .iter()
        .any(|action| action.id == action_id)
    {
        return true;
    }
    let _ = action_id;
    false
}

/// Run a governed action for a bearer. This adapter identifies the key, charges its rate limit
/// and names the client surface; everything else is the check's.
async fn governed_action(
    api: Api,
    action: ActionDef,
    token: &str,
    surface: Surface,
    input: Value,
) -> Response {
    let charged = match api.guard.charge_token(token, action.id).await {
        Ok(charged) => charged,
        Err(status) => return answer_status(status),
    };
    let AdmittedKey { key_id, person_id } = charged.key;
    let refusal = Arc::new(std::sync::OnceLock::new());
    let host: Arc<dyn SocketHost> = Arc::new(GovernedKeyHost {
        state: api.sessions.clone(),
        gate: Gate {
            admin_window: api.guard.auth.admin_window.clone(),
            pool: api.pool.clone(),
            surface,
            caller: Caller::Key {
                auth: Box::new(api.guard.auth.clone()),
                person: person_id.clone(),
                key_hash: key_id.clone(),
            },
            refusal: refusal.clone(),
        },
        person_id,
        key_id,
    });
    // A task of its own: a client that goes away must not abandon a change half made.
    let finished = tokio::spawn(async move {
        dispatch_plugin_action(&api, action, host, input, ACTION_LIMIT).await
    })
    .await;
    let result = match finished {
        Ok(Ok(result)) => result,
        Ok(Err(status)) => return answer_status(status),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let status = match (result.ok, refusal.get()) {
        (true, _) => StatusCode::OK,
        (false, Some(Refusal::NotPermitted)) => StatusCode::FORBIDDEN,
        (false, Some(Refusal::Challenge(challenge))) => {
            return (
                StatusCode::PRECONDITION_REQUIRED,
                Json(ChallengeEvent::new(action.id, *challenge)),
            )
                .into_response();
        }
        (false, Some(Refusal::Unavailable)) => StatusCode::SERVICE_UNAVAILABLE,
        (false, None) => StatusCode::BAD_REQUEST,
    };
    (status, Json(result.value)).into_response()
}

/// Run one action on a server plugin through its own socket worker, as `host`, and wait up to
/// `limit` for its result.
async fn dispatch_plugin_action(
    api: &Api,
    action: ActionDef,
    host: Arc<dyn SocketHost>,
    input: Value,
    limit: std::time::Duration,
) -> Result<PluginActionResult, StatusCode> {
    let input = serde_json::to_vec(&input).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut wire = Vec::new();
    encode_muxed_frame_into(
        0,
        &Frame::Call {
            call_id: 1,
            action_id: action.id,
            input_json: &input,
        },
        &mut wire,
    )
    .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut plugins = crate::plugins::SocketPlugins::new(api.sessions.plugins.clone(), host);
    let mut encoded = Vec::new();
    let immediate = match plugins.dispatch(&Bytes::from(wire), &mut encoded) {
        crate::plugins::Dispatch::Queued => None,
        crate::plugins::Dispatch::Refused(wire) => Some(wire),
        crate::plugins::Dispatch::Unhandled => return Err(StatusCode::NOT_FOUND),
    };
    let response = if let Some(wire) = immediate {
        wire
    } else {
        tokio::time::timeout(limit, async {
            loop {
                let reply = plugins
                    .recv()
                    .await
                    .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                if let Some(wire) = plugins.accept(reply, &mut encoded) {
                    let decoded = decode_muxed_frame(&wire).map_err(|_| StatusCode::BAD_GATEWAY)?;
                    if decoded.stream_id == 0
                        && matches!(decoded.frame, Frame::Result { call_id: 1, .. })
                    {
                        break Ok::<Bytes, StatusCode>(wire);
                    }
                }
            }
        })
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)??
    };
    let decoded = decode_muxed_frame(&response).map_err(|_| StatusCode::BAD_GATEWAY)?;
    match decoded.frame {
        Frame::Result {
            call_id: 1,
            ok,
            json,
        } if decoded.stream_id == 0 => {
            let value = serde_json::from_slice(json).map_err(|_| StatusCode::BAD_GATEWAY)?;
            Ok(PluginActionResult { ok, value })
        }
        _ => Err(StatusCode::BAD_GATEWAY),
    }
}

#[derive(Clone)]
struct Api {
    guard: ActionGuard,
    removal: Removal,
    pool: SqlitePool,
    sessions: WebSocketState,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemovalInput {
    host_id: Uuid,
    /// D28 / `DryRun::Required`: every caller states whether this is the review or the removal.
    /// The route has already taken out and checked `review_token` for a removal.
    dry_run: bool,
}

/// Why an API action failed, carrying the plain protected-host reason as its own 409 answer.
enum ActionFailure {
    /// The ordinary status-only refusal.
    Status(StatusCode),
    /// The host is the infraternal agent on your server (#901, Q10).
    ServerAgent,
}
impl ActionFailure {
    /// The status this failure answers with.
    fn status(&self) -> StatusCode {
        match self {
            Self::Status(status) => *status,
            Self::ServerAgent => StatusCode::CONFLICT,
        }
    }
    /// The HTTP response, including the plain reason for a protected host.
    fn into_response(self) -> Response {
        match self {
            Self::Status(status) => answer_status(status),
            Self::ServerAgent => (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": crate::auth::Error::ServerAgentProtected.to_string(),
                    "code": "server_agent",
                })),
            )
                .into_response(),
        }
    }
}

/// Mounts the bearer action adapter beside the browser handlers; each adapter calls the same
/// inventory, removal, session-snapshot and health paths used by the app.
pub(crate) fn router(
    pool: SqlitePool,
    removal: Removal,
    sessions: WebSocketState,
    guard: ActionGuard,
) -> Router {
    let api = Api {
        guard,
        removal,
        pool,
        sessions,
    };
    Router::new()
        .route("/v1/actions/{action_id}", post(action))
        .route("/v1/move/confirm", post(move_confirm))
        .layer(axum::extract::DefaultBodyLimit::max(32 * 1024))
        .with_state(api)
}

/// A live key asks where this server lives now (D478, #784). A CLI that was told about a move
/// (`infraternal-moved-to`, checked with its own key) calls this on the NEW address before it
/// saves that address: a 200 here proves the new address answers over TLS the CLI trusts and
/// knows its key. Unknown, ended and missing keys get the same refusals as every action.
async fn move_confirm(State(api): State<Api>, headers: HeaderMap) -> Response {
    let Some(token) = bearer_only(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if let Err(status) = api.guard.admit_token(token, "server.move.confirm").await {
        return answer_status(status);
    }
    Json(json!({"origin": &*api.guard.auth.origin()})).into_response()
}

/// The response for a call that ends with a bare status. A refusal says so in the one sentence
/// every surface uses, whatever refused it: an unknown, ended or unscoped key, or the authority
/// check (#686). Every refused call reads the same, so a caller learns nothing about an action
/// from its refusal. Other statuses carry no body.
fn answer_status(status: StatusCode) -> Response {
    if status == StatusCode::FORBIDDEN {
        let refusal = Refusal::NotPermitted.message();
        (status, Json(json!({"error": refusal}))).into_response()
    } else {
        status.into_response()
    }
}

/// Admit a bearer-only action, enforce its review contract, and record the audited result.
async fn action(
    State(api): State<Api>,
    Path(action_id): Path<String>,
    headers: HeaderMap,
    source: Option<axum::Extension<crate::runtime::ClientAddress>>,
    Json(input): Json<Value>,
) -> Response {
    // This surface is bearer-only. Cookies do not establish API authority and need no CSRF path.
    let Some(token) = bearer_only(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // The key is admitted before the response depends on the catalogue: any bearer that is
    // not a live stored key gets the same 403 (or 429) for every id, so it cannot tell which
    // actions exist or are key-callable. The in-memory lookup only names the audit row.
    let action = shared_action(&api.sessions, &action_id);
    if let Some(action) = action.filter(|action| {
        is_governed(action.id)
            && (action.key_callable()
                || (action.api_scope.is_some()
                    && action.proof() == infraternal_plugin_api::authority::Proof::EachTime))
    }) {
        let surface = Surface::reported(
            headers
                .get(SURFACE_HEADER)
                .and_then(|value| value.to_str().ok()),
        );
        return governed_action(api, action, token, surface, input).await;
    }
    let action = action.filter(key_may_request);
    let admitted = match api
        .guard
        .admit_token(token, action.map_or("unknown", |action| action.id))
        .await
    {
        Ok(admitted) => admitted,
        Err(status) => return answer_status(status),
    };
    let Some(action) = action else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let identity = match api.guard.authorize_admitted(admitted, &action).await {
        Ok(identity) => identity,
        Err(status) => return answer_status(status),
    };
    let Ok(now) = crate::runtime::unix_seconds() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let surface = Surface::reported(
        headers
            .get(keys::KEY_SURFACE_HEADER)
            .and_then(|value| value.to_str().ok()),
    );
    if action.effect == Effect::Read {
        // Reads are counted per key and minute, not written one row per call (J154 P2-1).
        #[cfg(feature = "mesh")]
        let log_machine = (action.id == crate::logs_access::SEARCH.id)
            .then(|| audit_target(&input).and_then(|machine| machine.parse().ok()))
            .flatten();
        let result = run_action(
            &api,
            action,
            identity.clone(),
            input,
            now,
            0,
            surface.label(),
        )
        .await;
        let ok = matches!(&result, Ok((_, true)));
        // Only the log-access checks below read the failure status, and they exist with `mesh`.
        #[cfg(feature = "mesh")]
        let failed_status = result.as_ref().err().map(ActionFailure::status);
        if let Err(status) = api.guard.record_read(&identity, action.id, ok, now).await {
            return answer_status(status);
        }
        #[cfg(feature = "mesh")]
        if let Some(machine) = log_machine
            && !matches!(
                failed_status,
                Some(StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN)
            )
            && let Err(status) =
                crate::logs_access::authorize_reply(&api.pool, &api.guard.auth, &identity, machine)
                    .await
        {
            return answer_status(status);
        }
        #[cfg(feature = "mesh")]
        if matches!(failed_status, Some(StatusCode::SERVICE_UNAVAILABLE))
            && action.id == crate::logs_access::SEARCH.id
            && let Some(message) = api
                .sessions
                .logs_role
                .as_deref()
                .and_then(crate::logs_role::Role::read_unavailable)
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": message})),
            )
                .into_response();
        }
        return match result {
            Ok((value, true)) => value.into_response(),
            Ok((value, false)) => (StatusCode::BAD_REQUEST, value).into_response(),
            Err(failure) => failure.into_response(),
        };
    }
    // A submitted ID can have the same shape as a bearer secret. The key writer records
    // the stored digest only after resolving the target on the caller's account.
    let target_id = if action.id == infraternal_plugin_api::KEYS_REVOKE.id {
        None
    } else {
        audit_target(&input)
    };
    let audit_id = match api
        .guard
        .begin_audit(&identity, &action_id, target_id.as_deref(), now)
        .await
    {
        Ok(audit_id) => audit_id,
        Err(status) => return answer_status(status),
    };
    let mut input = input;
    let review = match review_gate(&api, &identity, &action, &mut input, audit_id, now).await {
        Ok(review) => review,
        Err(response) => return *response,
    };
    if action.id == infraternal_plugin_remote::REMOVE.id
        && matches!(review, Some(ReviewStep::Reviewed))
    {
        let removal = serde_json::from_value::<RemovalInput>(input);
        let result = match removal {
            Ok(removal) => {
                api.removal
                    .request_key_removal(
                        &identity,
                        removal.host_id,
                        audit_id,
                        surface,
                        source.map(|axum::Extension(source)| source.0),
                        now,
                    )
                    .await
            }
            Err(_) => Err(crate::auth::Error::Invalid),
        };
        match result {
            Ok(challenge) => {
                return (StatusCode::PRECONDITION_REQUIRED, Json(challenge)).into_response();
            }
            Err(crate::auth::Error::ServerAgentProtected) => {
                let _ = api
                    .guard
                    .finish_audit(audit_id, "denied", Some("server_agent"), now)
                    .await;
                return ActionFailure::ServerAgent.into_response();
            }
            Err(_) => {
                let _ = api
                    .guard
                    .finish_audit(audit_id, "denied", Some("approval_unavailable"), now)
                    .await;
                return answer_status(StatusCode::FORBIDDEN);
            }
        }
    }
    let result = run_action(
        &api,
        action,
        identity.clone(),
        input,
        now,
        audit_id,
        surface.label(),
    )
    .await;
    match result {
        // Host changes and key revokes finish their audit row in the writer transaction.
        Ok((value, true))
            if matches!(
                action_id.as_str(),
                "remote.host.remove" | "remote.host.forget" | "keys.revoke"
            ) && matches!(review, Some(ReviewStep::Reviewed)) =>
        {
            value.into_response()
        }
        Ok((mut value, true)) => {
            let dry_run = matches!(review, Some(ReviewStep::DryRun { .. }));
            if let Some(ReviewStep::DryRun { binding }) = review {
                let token = api
                    .guard
                    .issue_review(&identity, &action, binding, now)
                    .await;
                if attach_review(&mut value.0, token).is_none() {
                    let _ = api.guard.finish_audit(audit_id, "failed", None, now).await;
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }
            let result = dry_run.then_some("dry_run");
            if api
                .guard
                .finish_audit(audit_id, "complete", result, now)
                .await
                .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            value.into_response()
        }
        Ok((value, false)) => {
            let _ = api
                .guard
                .finish_audit(audit_id, "failed", Some("handler_refused"), now)
                .await;
            (StatusCode::BAD_REQUEST, value).into_response()
        }
        Err(failure) => {
            let status = failure.status();
            let state = if status == StatusCode::TOO_MANY_REQUESTS
                || matches!(&failure, ActionFailure::ServerAgent)
            {
                "denied"
            } else {
                "failed"
            };
            let _ = api.guard.finish_audit(audit_id, state, None, now).await;
            failure.into_response()
        }
    }
}

/// D28: a destructive key action runs only with the token of its own dry run. Returns the
/// call's review step, or the finished refusal; refusals complete the open audit row.
async fn review_gate(
    api: &Api,
    identity: &AuthorizedKey,
    action: &ActionDef,
    input: &mut Value,
    audit_id: i64,
    now: i64,
) -> Result<Option<ReviewStep>, Box<Response>> {
    if action.dry_run != DryRun::Required {
        return Ok(None);
    }
    match api.guard.review_step(identity, action, input, now).await {
        Ok(Ok(step)) => Ok(Some(step)),
        Ok(Err(refusal)) => {
            let _ = api
                .guard
                .finish_audit(audit_id, "denied", Some(refusal.code()), now)
                .await;
            Err(Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": refusal.code(), "message": refusal.message()})),
                )
                    .into_response(),
            ))
        }
        Err(status) => {
            let _ = api.guard.finish_audit(audit_id, "failed", None, now).await;
            Err(Box::new(answer_status(status)))
        }
    }
}

/// Add a dry run's review token to its result; `None` when either is missing.
fn attach_review(result: &mut Value, token: Option<String>) -> Option<()> {
    let fields = result.as_object_mut()?;
    fields.insert("review_token".to_owned(), token?.into());
    fields.insert("review_expires_in".to_owned(), REVIEW_TOKEN_SECONDS.into());
    Some(())
}

/// Run one authorized, key-callable action. `audit_id` is the changing action's open audit
/// row (a removal completes it in its own transaction); reads pass 0 and never use it.
async fn run_action(
    api: &Api,
    action: ActionDef,
    identity: AuthorizedKey,
    input: Value,
    now: i64,
    audit_id: i64,
    surface: &'static str,
) -> Result<(Json<Value>, bool), ActionFailure> {
    match action.id {
        "keys.list" | "keys.revoke" => key_action(
            &api.guard.auth,
            action,
            identity,
            input,
            now,
            audit_id,
            surface,
        )
        .await
        .map_err(ActionFailure::Status),
        #[cfg(feature = "mesh")]
        "logs.summary.search" => crate::logs_access::search(
            api.sessions.logs_role.as_deref(),
            &api.pool,
            &identity.person_id,
            input,
            now,
        )
        .await
        .map(|(value, ok)| (Json(value), ok))
        .map_err(ActionFailure::Status),
        "server.status" if !action.fresh_passkey => server_status(&api.pool)
            .await
            .map(|value| (value, true))
            .map_err(ActionFailure::Status),
        "sessions.list" if !action.fresh_passkey => session_list(api, &identity.person_id)
            .await
            .map(|value| (value, true))
            .map_err(ActionFailure::Status),
        "people.list" => api
            .guard
            .auth
            .people_list_for_key(&identity.person_id, now)
            .await
            .map(|value| (Json(value), true))
            .map_err(|error| {
                if matches!(error, crate::auth::Error::Denied) {
                    ActionFailure::Status(StatusCode::FORBIDDEN)
                } else {
                    ActionFailure::Status(StatusCode::SERVICE_UNAVAILABLE)
                }
            }),
        "remote.host.remove" => remove_host(api, &identity, &input).await,
        "remote.host.forget" if !action.fresh_passkey => {
            forget_host(api, &identity, &input, now, audit_id).await
        }
        // ssh.start uses the existing bounded bootstrap WebSocket adapter.
        "ssh.start" => Err(ActionFailure::Status(StatusCode::BAD_REQUEST)),
        _ if action.fresh_passkey => Err(ActionFailure::Status(StatusCode::NOT_FOUND)),
        _ => {
            let host: Arc<dyn SocketHost> = Arc::new(ApiActionHost {
                guard: api.guard.clone(),
                state: api.sessions.clone(),
                identity,
                scope: action
                    .api_scope
                    .ok_or(ActionFailure::Status(StatusCode::NOT_FOUND))?,
            });
            let limit = std::time::Duration::from_secs(15);
            dispatch_plugin_action(api, action, host, input, limit)
                .await
                .map(|result| (Json(result.value), result.ok))
                .map_err(ActionFailure::Status)
        }
    }
}

/// The review token is removed and verified by the action adapter before this input is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRevokeInput {
    id: String,
    dry_run: bool,
}

/// An optional row cursor for one bounded page of active keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyListInput {
    after: Option<i64>,
}

/// Route both bearer key actions through the same account and storage checks as sessions.
async fn key_action(
    auth: &Auth,
    action: ActionDef,
    identity: AuthorizedKey,
    input: Value,
    now: i64,
    audit_id: i64,
    surface: &'static str,
) -> Result<(Json<Value>, bool), StatusCode> {
    let actor = KeyActor::Bearer {
        id: identity.key_id,
        surface,
    };
    let person = identity.person_id;
    let result = if action.id == infraternal_plugin_api::KEYS_LIST.id {
        let input: KeyListInput =
            serde_json::from_value(input).map_err(|_| StatusCode::BAD_REQUEST)?;
        auth.keys_list(&actor, &person, input.after, now)
            .await
            .map(Some)
    } else {
        let input: KeyRevokeInput =
            serde_json::from_value(input).map_err(|_| StatusCode::BAD_REQUEST)?;
        if input.dry_run {
            auth.keys_review(&actor, &person, &input.id, now).await
        } else {
            auth.keys_revoke(actor, person, &input.id, Some(audit_id), now)
                .await
        }
    };
    let value = result
        .map_err(|error| match error {
            crate::auth::Error::Denied => StatusCode::FORBIDDEN,
            crate::auth::Error::Invalid => StatusCode::BAD_REQUEST,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        })?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok((Json(value), true))
}

/// The audit names a target only as a parsed host UUID, never as caller-supplied text.
fn audit_target(input: &Value) -> Option<String> {
    input
        .get("host_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .map(|host| host.to_string())
}

async fn server_status(pool: &SqlitePool) -> Result<Json<Value>, StatusCode> {
    let healthy = crate::runtime::server_healthy(pool).await;
    if !healthy {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(Json(json!({
        "role": "server",
        "components": [{"name":"server","state":"running","state_detail":"ready"}]
    })))
}

async fn session_list(api: &Api, person_id: &str) -> Result<Json<Value>, StatusCode> {
    let snapshot = crate::websocket::terminal_sessions_snapshot(&api.sessions, person_id)
        .await
        .map_err(|()| StatusCode::SERVICE_UNAVAILABLE)?;
    if snapshot["type"] != "terminal.sessions.snapshot" {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let sessions = snapshot["session_ids"]
        .as_array()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .iter()
        .filter_map(Value::as_str)
        .map(|id| json!({"id":id,"name":id,"machine":"server"}))
        .collect::<Vec<_>>();
    Ok(Json(json!({"sessions":sessions})))
}

/// Return the scoped dry run. A reviewed write is sent to the exact approval route (D427).
async fn remove_host(
    api: &Api,
    identity: &AuthorizedKey,
    input: &Value,
) -> Result<(Json<Value>, bool), ActionFailure> {
    let request: RemovalInput = serde_json::from_value(input.clone())
        .map_err(|_| ActionFailure::Status(StatusCode::BAD_REQUEST))?;
    if request.dry_run {
        return api
            .removal
            .review_with_key(&identity.person_id, request.host_id)
            .await
            .map(|value| (Json(value), true))
            // The key was authorized above; a refusal here means the owner has no such live
            // host. 403 would read as a dead key to every client.
            .map_err(|error| match error {
                crate::auth::Error::ServerAgentProtected => ActionFailure::ServerAgent,
                crate::auth::Error::Denied => ActionFailure::Status(StatusCode::NOT_FOUND),
                _ => ActionFailure::Status(StatusCode::SERVICE_UNAVAILABLE),
            });
    }
    Err(ActionFailure::Status(StatusCode::PRECONDITION_REQUIRED))
}

/// Route Forget through its owner/state checks; the API guard has already enforced scope and review.
async fn forget_host(
    api: &Api,
    identity: &AuthorizedKey,
    input: &Value,
    now: i64,
    audit_id: i64,
) -> Result<(Json<Value>, bool), ActionFailure> {
    let request: RemovalInput = serde_json::from_value(input.clone())
        .map_err(|_| ActionFailure::Status(StatusCode::BAD_REQUEST))?;
    if request.dry_run {
        return api
            .removal
            .review_forget_with_key(&identity.person_id, request.host_id)
            .await
            .map(|value| (Json(value), true))
            .map_err(|error| match error {
                crate::auth::Error::ServerAgentProtected => ActionFailure::ServerAgent,
                crate::auth::Error::Invalid | crate::auth::Error::Denied => {
                    ActionFailure::Status(StatusCode::NOT_FOUND)
                }
                _ => ActionFailure::Status(StatusCode::SERVICE_UNAVAILABLE),
            });
    }
    api.removal
        .forget_with_key(
            &identity.key_id,
            &identity.person_id,
            request.host_id,
            audit_id,
            now,
        )
        .await
        .map(|value| (Json(value), true))
        // A reviewed host can become ineligible before the writer locks it. That is a
        // target conflict, not an invalid key; authority refusals retain their own status.
        .map_err(|error| match error {
            crate::auth::Error::ServerAgentProtected => ActionFailure::ServerAgent,
            crate::auth::Error::Invalid => ActionFailure::Status(StatusCode::CONFLICT),
            crate::auth::Error::Denied => ActionFailure::Status(StatusCode::FORBIDDEN),
            _ => ActionFailure::Status(StatusCode::SERVICE_UNAVAILABLE),
        })
}

/// Tests the authorization table, bearer parser and per-key admission independently of storage.
#[cfg(test)]
mod tests {
    use super::{KEY_CALLS_PER_WINDOW, RateLimit, bearer_only, bearer_token};
    use super::{Limits, UNKNOWN_CALLS_PER_WINDOW};
    use axum::http::{HeaderMap, HeaderValue, header};

    /// The shared catalogue exposes Forget only with hosts:write and a required review.
    #[test]
    #[cfg(feature = "remote")]
    fn forget_retired_host_action_requires_write_scope_and_review() {
        let forget = infraternal_plugin_remote::DESCRIPTOR
            .actions
            .iter()
            .find(|action| action.id == "remote.host.forget")
            .expect("forget is compiled");
        assert_eq!(forget.api_scope, Some("hosts:write"));
        assert!(forget.key_callable());
        assert_eq!(forget.dry_run, infraternal_plugin_api::DryRun::Required);
    }

    /// Keep serialized scope and tap rules in sync with the shared action registry.
    #[test]
    fn shared_descriptors_carry_api_scope_and_fresh_tap_metadata() {
        let actions = [
            (
                infraternal_plugin_remote::inventory::LIST,
                Some("hosts:read"),
                false,
            ),
            (infraternal_plugin_remote::REMOVE, Some("hosts:write"), true),
            (
                infraternal_plugin_ssh::manifest::START,
                Some("hosts:write"),
                false,
            ),
            (infraternal_plugin_remote::BOOTSTRAP_CA, None, true),
        ];
        for (action, scope, fresh_passkey) in actions {
            let value = serde_json::to_value(action).expect("serialize shared action metadata");
            assert_eq!(
                value["api_scope"],
                scope.map_or(serde_json::Value::Null, Into::into)
            );
            assert_eq!(value["fresh_passkey"], fresh_passkey);
        }
        assert_eq!(
            infraternal_plugin_api::CORE_API_ACTIONS
                .iter()
                .map(|action| action.api_scope)
                .collect::<Vec<_>>(),
            [
                Some("status:read"),
                Some("sessions:read"),
                Some("people:read")
            ]
        );
    }

    /// J137 P2-2, reframed by D333: walks every compiled action definition (core, server
    /// plugins and the infraternal agent's descriptors), so new canvas or MCP-visible actions
    /// are covered without editing this test.
    /// - Actions in the per-action-tap categories carry `fresh_passkey` and no key can start
    ///   them. Among compiled actions today that is CA setup. Key approval, role changes and
    ///   recovery or passkey changes are auth routes, each with its own tap bound to that one
    ///   action (D336): `action_tap::require_tap_tx`, the approval ceremony in `devices.rs`, or
    ///   the CA ceremonies.
    /// - A destructive action that declares an API scope also declares a required dry run.
    #[tokio::test]
    async fn every_compiled_action_follows_the_d333_tap_model() {
        use infraternal_plugin_api::{ActionDef, DryRun, Effect};
        const PER_ACTION_TAP: &[&str] = &["remote.ca.bootstrap", "remote.host.remove"];
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let runtime = crate::plugins::compiled(&pool).await.unwrap();
        let actions: Vec<ActionDef> = infraternal_plugin_api::CORE_API_ACTIONS
            .iter()
            .chain(infraternal_plugin_api::KEY_ACTIONS)
            .chain(runtime.actions())
            .chain(
                infraternal_agent::plugins::descriptors()
                    .iter()
                    .flat_map(|descriptor| descriptor.actions),
            )
            .copied()
            .collect();
        assert!(
            actions
                .iter()
                .any(|action| action.effect == Effect::Destructive),
            "the walk must see destructive actions"
        );
        assert!(actions.iter().any(|action| action.id == "remote.host.list"));
        for id in PER_ACTION_TAP {
            let action = actions
                .iter()
                .find(|action| action.id == *id)
                .unwrap_or_else(|| panic!("{id} is compiled"));
            assert!(action.fresh_passkey, "{id} needs a tap for each run");
        }
        let removal = actions
            .iter()
            .find(|action| action.id == "remote.host.remove")
            .expect("removal is compiled");
        assert!(
            !removal.key_callable(),
            "D427 host removal needs an exact tap"
        );
        for action in &actions {
            if action.fresh_passkey {
                assert!(
                    !action.key_callable(),
                    "{} would let a key skip its tap",
                    action.id
                );
            }
            if action.effect == Effect::Destructive && action.api_scope.is_some() {
                assert_eq!(
                    action.dry_run,
                    DryRun::Required,
                    "{} is destructive and key-scoped without a required dry run",
                    action.id
                );
            }
        }
    }

    /// The update and publish node actions are the governed set (#686). Each declares the key
    /// scope of its area (D371) with read and write apart, and none is on D333's tap-each-time
    /// list, so an approved in-scope key runs it.
    #[test]
    #[cfg(all(feature = "release", feature = "mesh"))]
    fn governed_actions_are_scoped_ordinary_actions() {
        use infraternal_plugin_api::{ActionDef, Effect};
        let governed: Vec<ActionDef> = infraternal_plugin_release::descriptor::UPDATE_ACTIONS
            .into_iter()
            .chain(infraternal_plugin_mesh::descriptor::PUBLISH_ACTIONS)
            .collect();
        assert_eq!(governed.len(), 10);
        for action in governed {
            assert!(super::is_governed(action.id), "{}", action.id);
            assert!(action.key_callable(), "{}", action.id);
            let area = if action.id.starts_with("release.") {
                "settings"
            } else {
                "mesh"
            };
            let kind = if action.effect == Effect::Read {
                "read"
            } else {
                "write"
            };
            assert_eq!(
                action.api_scope,
                Some(format!("{area}:{kind}").as_str()),
                "{}",
                action.id
            );
        }
        assert!(!super::is_governed("release.channel.set"));
        assert!(!super::is_governed("mesh.publish.assignment"));
        assert!(!super::is_governed("remote.host.remove"));
    }

    #[test]
    fn bearer_tokens_are_read_only_from_one_authorization_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fixture"),
        );
        assert_eq!(bearer_token(&headers), Some("fixture"));
        assert_eq!(bearer_only(&headers), Some("fixture"));
        headers.insert(header::COOKIE, HeaderValue::from_static("session=fixture"));
        assert_eq!(bearer_only(&headers), None);
        headers.remove(header::COOKIE);
        headers.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer second"),
        );
        assert_eq!(bearer_token(&headers), None);
        headers.remove(header::AUTHORIZATION);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic fixture"),
        );
        assert_eq!(bearer_token(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer key with space"),
        );
        assert_eq!(bearer_token(&headers), None);
    }

    /// J137 P3-5: the audit keeps a target only as a parsed host UUID, never caller text.
    #[test]
    fn audit_targets_are_parsed_host_ids_only() {
        use serde_json::json;
        let host = uuid::Uuid::new_v4();
        assert_eq!(
            super::audit_target(&json!({"host_id": host.to_string().to_uppercase()})),
            Some(host.to_string())
        );
        for input in [
            json!({"host_id": "not-a-uuid"}),
            json!({"host_id": "\u{1b}[2J"}),
            json!({"host_id": 7}),
            json!({}),
        ] {
            assert_eq!(super::audit_target(&input), None, "{input}");
        }
    }

    /// A host clock set back never reopens a receipt: the store keeps the latest time it saw.
    #[test]
    fn a_clock_set_back_never_extends_a_review_token() {
        use super::{REVIEW_TOKEN_SECONDS, ReviewRefusal, Reviews};
        let mut reviews = Reviews::default();
        let (action, binding) = ("remote.host.remove", r#"{"host_id":"a"}"#);
        let token = reviews
            .issue("key", action, binding.to_owned(), 1_000)
            .unwrap();
        // Another presentation sees a time past the window; the clock then goes back inside it.
        let _ = reviews.spend(
            "unknown",
            "key",
            action,
            binding,
            1_000 + REVIEW_TOKEN_SECONDS + 5,
        );
        assert_eq!(
            reviews.spend(&token, "key", action, binding, 1_010),
            Err(ReviewRefusal::Invalid)
        );
    }

    /// D28, J154 P2-2: a review token is spent once, by the same key, for the same action and
    /// input, before it expires; any presentation spends it.
    #[test]
    fn review_tokens_are_single_use_bound_and_short_lived() {
        use super::{REVIEW_TOKEN_SECONDS, ReviewRefusal, Reviews};
        let mut reviews = Reviews::default();
        let action = "remote.host.remove";
        let binding = r#"{"host_id":"a"}"#;
        let token = reviews
            .issue("key", action, binding.to_owned(), 100)
            .unwrap();
        assert_eq!(reviews.spend(&token, "key", action, binding, 101), Ok(()));
        assert_eq!(
            reviews.spend(&token, "key", action, binding, 101),
            Err(ReviewRefusal::Invalid),
            "a replay is refused"
        );
        for (key, action_id, bound, now) in [
            ("other-key", action, binding, 101),
            ("key", "ssh.start", binding, 101),
            ("key", action, r#"{"host_id":"b"}"#, 101),
        ] {
            let token = reviews
                .issue("key", action, binding.to_owned(), 100)
                .unwrap();
            assert_eq!(
                reviews.spend(&token, key, action_id, bound, now),
                Err(ReviewRefusal::Invalid),
                "{key} {action_id} {bound} {now}"
            );
            assert_eq!(
                reviews.spend(&token, "key", action, binding, 101),
                Err(ReviewRefusal::Invalid),
                "a refused presentation spends the token"
            );
        }
        // Time only moves forward in one store, so the expiry case comes last.
        let token = reviews
            .issue("key", action, binding.to_owned(), 300)
            .unwrap();
        assert_eq!(
            reviews.spend(&token, "key", action, binding, 300 + REVIEW_TOKEN_SECONDS),
            Err(ReviewRefusal::Invalid),
            "an expired receipt is refused"
        );
        assert!(reviews.is_empty());
    }

    #[test]
    fn review_binding_ignores_only_the_review_fields_and_key_order() {
        use serde_json::json;
        let mut first = json!({"host_id":"a","dry_run":true,"x":1});
        let mut second = json!({"x":1,"review_token":"t","dry_run":false,"host_id":"a"});
        let (dry, token, one) = super::review_fields(&mut first).unwrap();
        assert!(dry && token.is_none());
        let (dry, token, two) = super::review_fields(&mut second).unwrap();
        assert!(!dry && token.as_deref() == Some("t"));
        assert_eq!(one, two);
        assert!(
            second.get("review_token").is_none(),
            "the handler never sees the token"
        );
        assert!(super::review_fields(&mut json!({"host_id":"a"})).is_err());
        assert!(super::review_fields(&mut json!({"dry_run":false,"review_token":7})).is_err());
    }

    #[test]
    fn key_action_rate_limit_is_bounded_and_expires_after_one_minute() {
        let mut limit = RateLimit::default();
        for _ in 0..30 {
            assert!(limit.admit(100, KEY_CALLS_PER_WINDOW));
        }
        assert!(!limit.admit(100, KEY_CALLS_PER_WINDOW));
        assert!(!limit.admit(99, KEY_CALLS_PER_WINDOW));
        assert!(limit.first_denial());
        assert!(!limit.first_denial());
        assert!(limit.admit(160, KEY_CALLS_PER_WINDOW));
        assert!(
            limit.first_denial(),
            "a new window may audit one denial again"
        );
    }

    /// An ended key keeps its hash-only bucket for the current window, then joins the unknown pool.
    #[test]
    fn ended_key_bucket_expires_and_unknown_bearers_still_share_a_limit() {
        let mut limits = Limits::default();
        let ended_hash = "hash-of-ended-key";

        assert!(limits.admit_stored_key(ended_hash, 100));
        for _ in 1..KEY_CALLS_PER_WINDOW {
            assert!(limits.admit_missing_key(ended_hash, 100));
        }
        assert!(!limits.admit_missing_key(ended_hash, 100));

        assert!(limits.admit_missing_key("unknown-one", 100));
        assert!(limits.admit_missing_key("unknown-two", 100));
        assert!(limits.admit_missing_key(ended_hash, 160));
        assert!(!limits.keys.contains_key(ended_hash));
        for _ in 1..UNKNOWN_CALLS_PER_WINDOW {
            assert!(limits.admit_missing_key("another-unknown", 160));
        }
        assert!(!limits.admit_missing_key("last-unknown", 160));
    }
}
