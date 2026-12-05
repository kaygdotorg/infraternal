//! Same-account API key inventory and revocation for sessions and scoped clients (#741).

use super::{Auth, Error, Result, hash, require_live_session_tx, reviews::REVIEW_TOKEN_SECONDS};
use infraternal_plugin_api::{KEYS_LIST, KEYS_REVOKE, is_api_key_id, storage::begin_immediate};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Row as _, Sqlite, Transaction};
use std::sync::atomic::Ordering;

/// Client-reported audit label. It grants no authority.
#[cfg(feature = "remote")]
pub(crate) const KEY_SURFACE_HEADER: &str = "infraternal-surface";

/// Return one extra row to tell the caller whether to request another page.
const KEY_PAGE_SIZE: u8 = 64;
/// D430 ends key change history after 90 days in Community.
pub(crate) const KEY_AUDIT_AGE: i64 = 90 * 86_400;
/// Prune on requests at most once an hour. There is no background task.
const KEY_PRUNE_INTERVAL: i64 = 3600;

/// A capability admitted by its adapter. Every operation rechecks it in SQLite.
pub(crate) enum KeyActor {
    /// Same-origin signed-in browser.
    Session(String),
    /// API, CLI or MCP key, identified by its stored digest.
    #[cfg(feature = "remote")]
    Bearer { id: String, surface: &'static str },
}

/// Stable public metadata. The stored digest can be copied into a revoke request.
#[derive(Serialize)]
struct Key {
    id: String,
    device: String,
    scopes: Vec<String>,
    expires_at: Option<i64>,
    hard_expires_at: Option<i64>,
    /// Join settings and the latest projected keeper receipt, when this key allows joins.
    #[serde(skip_serializing_if = "Option::is_none")]
    join: Option<JoinSummary>,
}

/// Public activity derived from ordered roster admissions.
#[derive(Serialize)]
struct JoinSummary {
    /// Immutable choices approved when the key was created.
    settings: Value,
    /// Use number from the most recent committed receipt.
    uses: i64,
    /// Last admitted machine's inventory label.
    last_machine: Option<String>,
}

/// A target lookup also distinguishes recent policy inactivity from a permanent tombstone.
pub(super) struct KeyTarget {
    /// Public digest that identifies this key.
    pub(super) id: String,
    /// Label given to the key when it was created.
    pub(super) device: String,
    active: bool,
    /// Whether the key has a permanent tombstone.
    pub(super) dead: bool,
    /// The signed setup policy that requires the join-key revoke path.
    pub(super) join_policy: Option<Vec<u8>>,
}

/// A key high-water mark can be ahead of the browser session and audit clock.
struct KeyClock {
    wall: i64,
    deadline: i64,
}

/// Use the same effective deadline for inventory, target review and bearer liveness.
/// Caller-supplied values are bound outside the statement.
macro_rules! effective_deadline {
    () => {
        "MIN(k.expires_at,CASE k.inactivity_seconds WHEN 0 THEN 9223372036854775807 ELSE k.renewed_at+COALESCE(k.inactivity_seconds,s.api_key_lifetime_days*86400) END,COALESCE(k.hard_expires_at,9223372036854775807))"
    };
}
pub(super) use effective_deadline;

impl KeyActor {
    /// Verify the exact capability and person in the current SQLite snapshot.
    /// Bearer admission already handled renewal. This check takes no write.
    async fn require_live(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        person: &str,
        #[cfg_attr(not(feature = "remote"), allow(unused_variables))] scope: &str,
        clock: &KeyClock,
    ) -> Result<()> {
        let live: bool = match self {
            Self::Session(id) => {
                require_live_session_tx(tx, id, person, clock.wall).await?;
                sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL)",
                )
                .bind(person)
                .fetch_one(&mut **tx)
                .await?
            }
            #[cfg(feature = "remote")]
            Self::Bearer { id, .. } => {
                sqlx::query_scalar(concat!(
                    "SELECT EXISTS(SELECT 1 FROM api_keys k
                 JOIN users u ON u.id=k.user_id AND u.removed_at IS NULL
                 CROSS JOIN server_settings s WHERE s.id=1 AND k.token_hash=? AND k.user_id=?
                 AND k.dead=0 AND ",
                    effective_deadline!(),
                    ">? AND EXISTS(SELECT 1 FROM json_each(k.scopes) WHERE value=?))",
                ))
                .bind(id)
                .bind(person)
                .bind(clock.deadline)
                .bind(scope)
                .fetch_one(&mut **tx)
                .await?
            }
        };
        if live { Ok(()) } else { Err(Error::Denied) }
    }

    /// Identify the reported surface. It does not affect authority.
    fn surface(&self) -> &'static str {
        match self {
            Self::Session(_) => "web",
            #[cfg(feature = "remote")]
            Self::Bearer { surface, .. } => surface,
        }
    }

    /// Include a bearer actor's stored digest in its audit.
    fn key_id(&self) -> Option<&str> {
        match self {
            Self::Session(_) => None,
            #[cfg(feature = "remote")]
            Self::Bearer { id, .. } => Some(id),
        }
    }
}

impl Auth {
    /// Sample both clocks once inside the transaction. Only key deadlines use the high-water
    /// mark. A read raises the in-memory floors but never writes: the next key write persists
    /// the key floor, so a key seen as expired cannot look active to a later read.
    async fn snapshot_time(&self, tx: &mut Transaction<'_, Sqlite>, now: i64) -> Result<KeyClock> {
        let (wall, deadline): (i64, i64) = sqlx::query_as(
            "SELECT MAX(?1,unixepoch()),MAX(?1,unixepoch(),api_key_time_high_water)
             FROM server_settings WHERE id=1",
        )
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
        let deadline = deadline.max(self.key_clock_floor.fetch_max(deadline, Ordering::Relaxed));
        Ok(KeyClock {
            wall: self.session_time(wall),
            deadline,
        })
    }
}

/// Persist the key clock floor inside a write the caller already makes.
async fn persist_key_floor(tx: &mut Transaction<'_, Sqlite>, deadline: i64) -> Result<()> {
    sqlx::query(
        "UPDATE server_settings SET api_key_time_high_water=MAX(api_key_time_high_water,?) WHERE id=1",
    )
    .bind(deadline)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The key primary index finds at most one row. Resolve ownership before returning metadata
/// or admitting any value as an audit target.
pub(super) async fn lookup_target(
    tx: &mut Transaction<'_, Sqlite>,
    person: &str,
    id: &str,
    now: i64,
) -> Result<Option<KeyTarget>> {
    let row = sqlx::query(concat!(
        "SELECT k.token_hash,k.device,k.dead,",
        effective_deadline!(),
        " AS deadline,p.policy_id FROM api_keys k CROSS JOIN server_settings s
         LEFT JOIN api_join_policies p ON p.key_id=k.token_hash
         WHERE s.id=1 AND k.token_hash=? AND k.user_id=?",
    ))
    .bind(id)
    .bind(person)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| {
        let dead: bool = row.get("dead");
        KeyTarget {
            id: row.get("token_hash"),
            device: row.get("device"),
            active: !dead && row.get::<i64, _>("deadline") > now,
            dead,
            join_policy: row.get("policy_id"),
        }
    }))
}

/// Use the account index and its row order. Selection and expiry filtering happen in SQLite.
/// This holds only a read snapshot while it may scan retained rows.
async fn inventory_page(
    tx: &mut Transaction<'_, Sqlite>,
    person: &str,
    after: i64,
    now: i64,
) -> Result<Value> {
    let mut rows = sqlx::query(concat!(
        "SELECT k.rowid AS cursor,k.token_hash,k.device,k.scopes,k.hard_expires_at,",
        effective_deadline!(),
        " AS deadline,p.settings,COALESCE(h.use_number,0) AS uses,h.hostname AS last_machine
         FROM api_keys k INDEXED BY api_keys_user
         LEFT JOIN api_join_policies p ON p.key_id=k.token_hash
         LEFT JOIN api_join_hosts h ON h.policy_id=p.policy_id AND h.use_number=(
            SELECT MAX(used.use_number) FROM api_join_hosts used WHERE used.policy_id=p.policy_id
         )
         CROSS JOIN server_settings s
         WHERE s.id=1 AND k.user_id=? AND k.rowid>? AND k.dead=0 AND ",
        effective_deadline!(),
        ">? ORDER BY k.rowid LIMIT ?",
    ))
    .bind(person)
    .bind(after)
    .bind(now)
    .bind(i64::from(KEY_PAGE_SIZE) + 1)
    .fetch_all(&mut **tx)
    .await?;
    let limit = usize::from(KEY_PAGE_SIZE);
    let next_cursor = (rows.len() > limit).then(|| rows[limit - 1].get::<i64, _>("cursor"));
    rows.truncate(limit);
    let keys = rows
        .into_iter()
        .map(|row| {
            let settings: Option<String> = row.get("settings");
            let join = settings
                .map(|settings| -> Result<JoinSummary> {
                    Ok(JoinSummary {
                        settings: serde_json::from_str(&settings)?,
                        uses: row.get("uses"),
                        last_machine: row.get("last_machine"),
                    })
                })
                .transpose()?;
            let deadline: i64 = row.get("deadline");
            Ok(Key {
                id: row.get("token_hash"),
                device: row.get("device"),
                scopes: serde_json::from_str(row.get("scopes"))?,
                expires_at: (deadline != i64::MAX).then_some(deadline),
                hard_expires_at: row.get("hard_expires_at"),
                join,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"keys": keys, "next_cursor": next_cursor}))
}

impl Auth {
    /// Use the first page in auth fixtures that inspect a small inventory.
    #[cfg(test)]
    pub(super) async fn api_list(&self, token: &str, now: i64) -> Result<Value> {
        self.api_list_page(token, None, now)
            .await
            .map(|mut page| page["keys"].take())
    }

    /// List a signed-in person's active keys with the same reader as the bearer adapter.
    pub(super) async fn api_list_page(
        &self,
        token: &str,
        after: Option<i64>,
        now: i64,
    ) -> Result<Value> {
        let session = self.session(token, now).await?;
        #[cfg(feature = "remote")]
        if session.owner {
            self.replay_setup_claims().await?;
        }
        self.keys_list(
            &KeyActor::Session(hash(token)),
            &session.user_id,
            after,
            now,
        )
        .await
    }

    /// Review or consume a receipt for this exact session and key, without a new tap.
    pub(super) async fn api_revoke(
        &self,
        token: &str,
        id: &str,
        dry_run: bool,
        review_token: Option<&str>,
        now: i64,
    ) -> Result<Option<Value>> {
        let session = self.session(token, now).await?;
        let session_id = hash(token);
        let actor = KeyActor::Session(session_id.clone());
        if dry_run {
            if review_token.is_some() {
                return Err(Error::Invalid);
            }
            let Some(mut preview) = self.keys_review(&actor, &session.user_id, id, now).await?
            else {
                return Ok(None);
            };
            let receipt = self
                .key_reviews
                .lock()
                .await
                .issue(&session_id, KEYS_REVOKE.id, id.to_owned(), now)
                .ok_or(Error::Throttled)?;
            preview["review_token"] = receipt.into();
            preview["review_expires_in"] = REVIEW_TOKEN_SECONDS.into();
            return Ok(Some(preview));
        }
        let receipt = review_token
            .filter(|receipt| is_api_key_id(receipt))
            .ok_or(Error::Invalid)?;
        self.key_reviews
            .lock()
            .await
            .spend(receipt, &session_id, KEYS_REVOKE.id, id, now)
            .map_err(|_| Error::Invalid)?;
        self.keys_revoke(actor, session.user_id, id, None, now)
            .await
    }

    /// Take a bounded inventory snapshot. Only the browser's audit takes the writer,
    /// after the inventory read transaction has ended.
    pub(crate) async fn keys_list(
        &self,
        actor: &KeyActor,
        person: &str,
        after: Option<i64>,
        now: i64,
    ) -> Result<Value> {
        let after = after.unwrap_or_default();
        if after < 0 {
            return Err(Error::Invalid);
        }
        let mut tx = self.pool.begin().await?;
        let clock = self.snapshot_time(&mut tx, now).await?;
        actor
            .require_live(
                &mut tx,
                person,
                KEYS_LIST.api_scope.unwrap_or_default(),
                &clock,
            )
            .await?;
        let page = inventory_page(&mut tx, person, after, clock.deadline).await?;
        tx.commit().await?;
        if matches!(actor, KeyActor::Session(_)) {
            self.audit_browser_inventory(person, clock.wall, clock.deadline)
                .await?;
        } else if self.key_audit_due(clock.wall) {
            // Leave the full Activity scan off the common API action path.
            let tx = begin_immediate(&self.pool).await?;
            self.finish_key_audit(tx, clock.wall).await?;
        }
        Ok(page)
    }

    /// Review one target under keys:write. Unknown and foreign IDs have the same result.
    pub(crate) async fn keys_review(
        &self,
        actor: &KeyActor,
        person: &str,
        id: &str,
        now: i64,
    ) -> Result<Option<Value>> {
        if !is_api_key_id(id) {
            return Err(Error::Invalid);
        }
        let mut tx = self.pool.begin().await?;
        let clock = self.snapshot_time(&mut tx, now).await?;
        actor
            .require_live(
                &mut tx,
                person,
                KEYS_REVOKE.api_scope.unwrap_or_default(),
                &clock,
            )
            .await?;
        let key = lookup_target(&mut tx, person, id, clock.deadline).await?;
        tx.commit().await?;
        Ok(key.map(|key| {
            let mut review = json!({
                "id": key.id, "device": key.device, "active": key.active,
                "revocable": !key.dead, "dry_run": true,
                "label": format!("Revoke {}", key.device),
                "effect": "Apps using this key lose access.",
            });
            if let Some(policy) = key
                .join_policy
                .and_then(|id| uuid::Uuid::from_slice(&id).ok())
            {
                review["join_policy_id"] = json!(policy);
                review["tap_required"] = json!(true);
            }
            review
        }))
    }

    /// Commit the owned key's permanent tombstone and audit before waking live users of the key.
    /// Keep commit and notification together if the client disconnects during the write.
    pub(crate) async fn keys_revoke(
        &self,
        actor: KeyActor,
        person: String,
        id: &str,
        audit_id: Option<i64>,
        now: i64,
    ) -> Result<Option<Value>> {
        if !is_api_key_id(id) {
            return Err(Error::Invalid);
        }
        let auth = self.clone();
        let id = id.to_owned();
        crate::completion::DetachOnDrop::new(Box::pin(async move {
            let mut tx = begin_immediate(&auth.pool).await?;
            let clock = auth.snapshot_time(&mut tx, now).await?;
            persist_key_floor(&mut tx, clock.deadline).await?;
            actor.require_live(&mut tx, &person, KEYS_REVOKE.api_scope.unwrap_or_default(), &clock).await?;
            let Some(key) = lookup_target(&mut tx, &person, &id, clock.deadline).await? else {
                return Ok(None);
            };
            if key.join_policy.is_some() {
                return Err(Error::FreshRequired);
            }
            let occurred_at = tombstone(&mut tx, &actor, &person, &key, clock.wall).await?;
            if let Some(audit_id) = audit_id {
                let result = if key.dead { "already_inactive" } else { "revoked" };
                let changed = sqlx::query("UPDATE api_action_audit SET state='complete',target_id=?,result=?,completed_at=? WHERE id=? AND key_id=? AND person_id=? AND action_id='keys.revoke' AND target_id IS NULL AND state='pending'")
                    .bind(&key.id)
                    .bind(result)
                    .bind(occurred_at)
                    .bind(audit_id)
                    .bind(actor.key_id())
                    .bind(&person)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                if changed != 1 {
                    return Err(Error::Denied);
                }
            }
            auth.finish_key_audit(tx, occurred_at).await?;
            if !key.dead {
                auth.revocations.publish(&person, None);
            }
            Ok(Some(json!({"id": key.id, "device": key.device, "active": false, "revoked": !key.dead})))
        }))
        .on_runtime(tokio::runtime::Handle::current())
        .await
    }

    /// Keep at most one browser inventory receipt per person per minute.
    async fn audit_browser_inventory(&self, person: &str, now: i64, deadline: i64) -> Result<()> {
        let mut tx = begin_immediate(&self.pool).await?;
        let inserted = sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
             SELECT ?,'keys.list','',0,?,'{\"source\":\"web\",\"outcome\":\"allowed\"}'
             WHERE COALESCE((SELECT occurred_at FROM mesh_audit
               WHERE user_id=? AND action='keys.list' ORDER BY id DESC LIMIT 1), -1)<?",
        )
        .bind(person)
        .bind(now)
        .bind(person)
        .bind(now - now.rem_euclid(60))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        // Persist the key floor only with a receipt that is written anyway, at most once a minute.
        if inserted > 0 {
            persist_key_floor(&mut tx, deadline).await?;
        }
        self.finish_key_audit(tx, now).await
    }

    /// Key actions prune their Activity at most once an hour.
    fn key_audit_due(&self, now: i64) -> bool {
        let last = self.key_audit_pruned_at.load(Ordering::Relaxed);
        now >= last.saturating_add(KEY_PRUNE_INTERVAL)
    }

    /// Apply retention as part of key activity without an idle worker. The request's own
    /// transaction commits first and never holds the delete. The first batch runs inline,
    /// which finishes the usual hourly amount; a larger backlog continues in a task that ends
    /// with the backlog.
    pub(super) async fn finish_key_audit(
        &self,
        tx: Transaction<'_, Sqlite>,
        now: i64,
    ) -> Result<()> {
        let due = self.key_audit_due(now);
        tx.commit().await?;
        // Retention is best effort: the caller's change is committed, so a prune error must
        // not fail it or skip what the caller does next (such as publishing a revocation).
        if due {
            self.key_audit_pruned_at.fetch_max(now, Ordering::Relaxed);
            if matches!(self.prune_key_activity(now, 1).await, Ok(true)) {
                let auth = self.clone();
                tokio::spawn(async move {
                    // A failed pass retries with the next hourly one.
                    let _ = auth.prune_key_activity(now, usize::MAX).await;
                });
            }
        }
        Ok(())
    }

    /// Delete key Activity past D430's limit in small transactions, oldest first.
    ///
    /// Rows enter `mesh_audit` in time order, so the table is read from the oldest row and
    /// stops at the first row that is new enough: nothing past it is read. Each batch reads
    /// at most [`KEY_PRUNE_BATCH`] rows by primary key and deletes the old key rows among
    /// them in one short writer transaction. The writer is released and the task sleeps
    /// [`KEY_PRUNE_YIELD`] between batches, so another write waits for one batch at most.
    /// `max_batches` bounds the work done by this call. Returns whether rows remain to scan.
    ///
    /// Invariants. A row at or after the first new-enough row is never deleted, so a recent
    /// row is never lost. A key row older than the limit that sits behind a newer row (a
    /// clock that stepped back) waits until the rows in front of it age out; it is never
    /// deleted early. `cursor` always names a retained row or is 0, so a row id reused after
    /// the table emptied is still read: ids only grow past the highest existing row.
    pub(crate) async fn prune_key_activity(&self, now: i64, max_batches: usize) -> Result<bool> {
        if self.key_prune.running.swap(true, Ordering::Acquire) {
            return Ok(false);
        }
        // Released on every exit, including the caller's future being dropped mid-batch.
        let _running = RunningGuard(&self.key_prune.running);
        self.prune_key_activity_batches(now, max_batches).await
    }

    /// The batch loop of [`Self::prune_key_activity`], run while its `running` flag is held.
    async fn prune_key_activity_batches(&self, now: i64, max_batches: usize) -> Result<bool> {
        let cutoff = self.key_prune.trusted(now).saturating_sub(KEY_AUDIT_AGE);
        for batch in 0..max_batches {
            if batch > 0 {
                // sleep: lets a waiting writer take the lock between prune batches.
                tokio::time::sleep(KEY_PRUNE_YIELD).await;
            }
            let mut tx = begin_immediate(&self.pool).await?;
            let cursor = self.key_prune.cursor.load(Ordering::Relaxed);
            let rows: Vec<(i64, String, i64)> = sqlx::query_as(
                "SELECT id,action,occurred_at FROM mesh_audit WHERE id>? ORDER BY id LIMIT ?",
            )
            .bind(cursor)
            .bind(KEY_PRUNE_BATCH)
            .fetch_all(&mut *tx)
            .await?;
            let scanned = rows.len();
            let (mut doomed, mut kept, mut reached_new) = (Vec::new(), cursor, false);
            for (id, action, occurred_at) in rows {
                if occurred_at >= cutoff {
                    reached_new = true;
                    break;
                }
                if action == "keys.list" || action == "keys.revoke" {
                    doomed.push(id);
                } else {
                    kept = id;
                }
            }
            if !doomed.is_empty() {
                sqlx::query("DELETE FROM mesh_audit WHERE id IN (SELECT value FROM json_each(?))")
                    .bind(json!(doomed).to_string())
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            self.key_prune.cursor.store(kept, Ordering::Relaxed);
            if reached_new || scanned < usize::try_from(KEY_PRUNE_BATCH).unwrap_or(usize::MAX) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Mark the owned key dead and add its Activity receipt inside the caller's writer transaction.
pub(super) async fn tombstone(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &KeyActor,
    person: &str,
    key: &KeyTarget,
    now: i64,
) -> Result<i64> {
    if key.dead {
        return Ok(now);
    }
    // The dead row keeps the retry receipt for 90 days from the first revoke.
    let revoked_at: i64 = sqlx::query_scalar(
        "UPDATE api_keys SET dead=1,expires_at=MAX(?,unixepoch()) WHERE token_hash=? AND user_id=? RETURNING expires_at",
    )
    .bind(now)
    .bind(&key.id)
    .bind(person)
    .fetch_one(&mut **tx)
    .await?;
    audit_revocation(tx, actor, person, &key.id, revoked_at).await?;
    Ok(revoked_at)
}

/// Clears the prune's `running` flag when dropped, so a cancelled request cannot stop pruning.
struct RunningGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for RunningGuard<'_> {
    /// Release the right to prune.
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Rows read per prune transaction. At this size a batch commits in well under 2 ms.
const KEY_PRUNE_BATCH: i64 = 200;
/// Pause between prune batches so a waiting writer takes the lock.
const KEY_PRUNE_YIELD: std::time::Duration = std::time::Duration::from_millis(2);

/// The newest Activity time, read from the last rows by primary key. `mesh_audit` has no index
/// on `occurred_at`, so `MAX(occurred_at)` would scan the whole table at every start; rows are
/// stored in time order, so the last 1,000 hold the newest time without a scan.
pub(super) const NEWEST_ACTIVITY_SQL: &str =
    "SELECT MAX(occurred_at) FROM (SELECT occurred_at FROM mesh_audit ORDER BY id DESC LIMIT 1000)";

/// State of the batched key Activity prune, in memory: a restart rescans from the start.
///
/// A pruned row cannot be restored, so the prune does not take the clock on trust. It keeps an
/// anchor `M0`: the newest Activity time stored before this process wrote anything (the start
/// time when the table is empty), paired with the monotonic instant it was read. Each prune
/// uses `trusted = min(now, M0 + elapsed + 1 day)` as its time, so a clock that is wrong and
/// ahead, at boot or later, can age out rows only as fast as real time passes. The prune never
/// skips and never moves `M0`; a clock that is behind is used as it is, which only keeps rows.
pub(crate) struct KeyPrune {
    /// Highest retained row already known to be older than the limit, or 0.
    cursor: std::sync::atomic::AtomicI64,
    /// Set while a prune holds the right to run; a second caller returns at once.
    pub(super) running: std::sync::atomic::AtomicBool,
    /// `M0` and the monotonic instant at which it was read.
    pub(super) anchor: std::sync::Mutex<(i64, std::time::Instant)>,
}

impl KeyPrune {
    /// The one constructor: anchor at `m0` read at `at`.
    pub(super) fn anchored(m0: i64, at: std::time::Instant) -> Self {
        Self {
            cursor: std::sync::atomic::AtomicI64::new(0),
            running: std::sync::atomic::AtomicBool::new(false),
            anchor: std::sync::Mutex::new((m0, at)),
        }
    }

    /// Anchor at the newest stored Activity time, read now. Call before this process writes
    /// any Activity. An empty table has nothing to prune, so the start time stands in.
    pub(super) async fn at_start(pool: &sqlx::SqlitePool) -> Result<Self> {
        let newest: Option<i64> = sqlx::query_scalar(NEWEST_ACTIVITY_SQL)
            .fetch_one(pool)
            .await?;
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
            });
        Ok(Self::anchored(
            newest.unwrap_or(wall),
            std::time::Instant::now(),
        ))
    }

    /// The time a prune may act on: `min(now, M0 + elapsed + 1 day)`.
    pub(super) fn trusted(&self, now: i64) -> i64 {
        const SLACK: i64 = 86_400;
        // A poisoned lock still holds a valid pair: use it, so a panic elsewhere cannot make
        // the prune trust the clock.
        let (m0, at) = *self
            .anchor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elapsed = i64::try_from(at.elapsed().as_secs()).unwrap_or(i64::MAX);
        now.min(m0.saturating_add(elapsed).saturating_add(SLACK))
    }
}

/// Write the Activity receipt in the same transaction as the revocation.
async fn audit_revocation(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &KeyActor,
    person: &str,
    target: &str,
    now: i64,
) -> Result<()> {
    let detail = json!({"source": actor.surface(), "key_id": actor.key_id(), "outcome": "revoked"});
    sqlx::query(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
         VALUES (?,'keys.revoke',?,0,?,?)",
    )
    .bind(person)
    .bind(target)
    .bind(now)
    .bind(detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}
