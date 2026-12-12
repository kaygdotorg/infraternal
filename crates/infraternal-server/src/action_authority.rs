//! The server's single authority check for governed actions, and the audit entry it writes
//! (D318, D333, D400, D410, #686).
//!
//! Each adapter authenticates its caller its own way and then holds a [`Gate`]: the browser socket
//! with its session, the bearer HTTP adapter with an API key (the remote command, the HTTP API
//! and MCP), and the private control socket with the kernel's peer credentials. All three ask the
//! same question in [`Gate::verify`], in this order:
//!
//! 1. **Is the caller live?** A session that is unlocked and unexpired, a key that is neither
//!    expired nor revoked, or a local uid that is root or the server's own account.
//! 2. **Does the caller hold the grant on the target?** The action's [`Grant`], evaluated in the
//!    same transaction. A key also needs the action's scope.
//! 3. **Is the proof enough (D333, D425)?** An ordinary browser change needs a recent passkey
//!    tap. An in-scope key needs no further tap for an ordinary change. The local operator needs
//!    neither a grant nor a tap for ordinary operations (D400). A tap-each-time action needs
//!    its own bound approval regardless of surface.
//!
//! An admitted caller is asked again at the handler's commit points ([`Admission::check`] and
//! [`Admission::recheck`]), so revocation, expiry and a closed window take effect during slow work.
//!
//! **Audit.** Every attempt leaves one entry in `action_audit`: the surface, the actor, the
//! person, the action, the resolved target and the outcome. A change has its own row. Reads and
//! refusals are counted per caller, action, target, outcome and minute, so repeating them cannot
//! grow the table at the caller's request rate; past [`COUNTED_TARGETS_PER_MINUTE`] targets in a
//! minute, further targets share the entry with an empty one. A read that its caller cancels, or
//! that ends with its connection, is counted as failed, `abandoned`. Entries live
//! [`AUDIT_RETENTION_SECONDS`]. Each outcome is also logged, because rolling an update back
//! restores the database copy taken before it (D295) and with it the audit as it was then. The
//! log therefore names the account and the target too, and a change is logged when it is
//! admitted, before it can restore anything.
//! A forward switch appends its immutable admission ID to the stored actor identity, keeping
//! the same actor prefix. A restored database can reuse a row number but not that admission ID.

#[cfg(any(feature = "remote", test))]
use crate::auth::Auth;
use infraternal_plugin_api::{
    ActionDef, AdminWindow, Operation,
    authority::{ActionCall, Admission, Challenge, Grant, Proof, Refusal, RestartAudit, Surface},
    fresh_session_tx,
    storage::begin_immediate,
};
use sqlx::{
    Connection, Sqlite, SqlitePool, Transaction,
    sqlite::{SqliteConnection, SqliteSynchronous},
};
use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::Duration,
};

/// How long an adapter waits for a governed action: a check downloads and verifies a release
/// (bounded at 60 s by the downloader) and may first wait for the update folder, so allow more.
pub(crate) const ACTION_LIMIT: Duration = Duration::from_secs(150);
/// Audit rows are kept for 90 days.
pub(crate) const AUDIT_RETENTION_SECONDS: i64 = 90 * 86_400;
/// Most distinct targets one caller's counted entries name in one minute. Further targets are
/// counted under an empty target, so naming ever new ones cannot grow the audit.
pub(crate) const COUNTED_TARGETS_PER_MINUTE: i64 = 16;
/// Most counted-read rows kept. Changes and refusals are never evicted before their age.
const COUNTED_READ_MAX_ROWS: i64 = 100_000;
/// A change still `pending` after this never finished: the caller went away or the server
/// restarted in the middle.
const PENDING_SECONDS: i64 = 3600;
/// Retention runs at most this often, piggybacked on an audit write; there is no idle task.
const PRUNE_INTERVAL_SECONDS: i64 = 3600;
/// When this process last pruned the action audit.
static LAST_PRUNE: AtomicI64 = AtomicI64::new(i64::MIN);

/// A governed action on the server machine may require its current owner.
pub(crate) struct OwnerGrant;

impl Grant for OwnerGrant {
    fn held<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        person: &'a str,
    ) -> infraternal_plugin_api::Operation<'a, Result<bool, Refusal>> {
        Box::pin(async move {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)",
            )
            .bind(person)
            .fetch_one(&mut **tx)
            .await
            .map_err(unavailable)
        })
    }
}

/// Whether a local caller with kernel uid `peer` is the local operator of a server whose process
/// runs as `server` (D400): root, or the server's own account. Nobody else.
#[must_use]
pub fn caller_allowed(peer: u32, server: u32) -> bool {
    peer == 0 || peer == server
}

/// Who an adapter authenticated. Each variant carries only what the check reads again.
#[cfg_attr(
    test,
    allow(
        clippy::large_enum_variant,
        reason = "Auth's test-only clocks add size without affecting production callers"
    )
)]
#[derive(Clone)]
pub(crate) enum Caller {
    /// A process on the server machine, identified by the kernel's peer credentials.
    #[cfg_attr(
        not(any(feature = "release", test)),
        expect(
            dead_code,
            reason = "only the control socket, built with `release`, has a local operator"
        )
    )]
    Local {
        /// The peer's effective uid, from `SO_PEERCRED`.
        uid: u32,
    },
    /// A signed-in browser.
    Session {
        /// The account the session belongs to.
        person: String,
        /// The one-way hash of the session cookie.
        token_hash: String,
    },
    /// An API key: the remote command, the HTTP API or MCP.
    #[cfg(any(feature = "remote", test))]
    Key {
        /// The key store, which owns expiry, renewal and revocation.
        auth: Box<Auth>,
        /// The account that approved the key.
        person: String,
        /// The one-way hash of the key.
        key_hash: String,
    },
}

impl Caller {
    /// The audit's actor kind and identifier. Never a secret.
    fn actor(&self) -> (&'static str, String) {
        match self {
            Self::Local { uid } => ("local", format!("uid:{uid}")),
            Self::Session { token_hash, .. } => ("session", token_hash.clone()),
            #[cfg(any(feature = "remote", test))]
            Self::Key { key_hash, .. } => ("key", key_hash.clone()),
        }
    }

    /// The account an authenticated remote caller claims, for the record of a refusal.
    fn person(&self) -> Option<&str> {
        match self {
            Self::Local { .. } => None,
            #[cfg(not(any(feature = "remote", test)))]
            Self::Session { person, .. } => Some(person),
            #[cfg(any(feature = "remote", test))]
            Self::Session { person, .. } | Self::Key { person, .. } => Some(person),
        }
    }
}

/// One caller's way into the check. An adapter builds it from what it authenticated and calls
/// [`Gate::admit`] for each governed call.
#[derive(Clone)]
pub(crate) struct Gate {
    /// The server database.
    pub(crate) pool: SqlitePool,
    /// Live server policy shared by admission and commit checks.
    pub(crate) admin_window: AdminWindow,
    /// Where the caller came from, for the audit.
    pub(crate) surface: Surface,
    /// The authenticated caller.
    pub(crate) caller: Caller,
    /// Where the adapter learns that the check refused, to answer with its own status. The audit
    /// never depends on it.
    pub(crate) refusal: Arc<OnceLock<Refusal>>,
}

impl Gate {
    /// Admit one call, or record why not.
    ///
    /// A remote call whose attempt cannot be recorded does not run. The local operator's call
    /// runs ordinary actions even then (D400): that account can do recovery on this machine, and this
    /// socket is the way back when the database cannot be written, for example on a full disk.
    /// Its attempt and outcome are then only in the log.
    ///
    /// # Errors
    /// The check's refusal, or [`Refusal::Unavailable`] when it could not be made or recorded.
    pub(crate) async fn admit(&self, call: &ActionCall<'_>) -> Result<Arc<dyn Admission>, Refusal> {
        match self.admit_recorded(call).await {
            Err(Refusal::Unavailable)
                if self.is_local_operator() && call.action.proof() != Proof::EachTime =>
            {
                tracing::warn!(
                    action = call.action.id,
                    target = call.target.as_deref().unwrap_or_default(),
                    "the action audit could not be written; the local operator's action runs and is logged only"
                );
                Ok(Arc::new(Admitted {
                    gate: self.clone(),
                    action: call.action,
                    person: None,
                    pending: None,
                    unrecorded: true,
                    target: Mutex::new(call.target.clone()),
                    refused: Mutex::new(None),
                    finished: AtomicBool::new(false),
                }))
            }
            verdict => verdict,
        }
    }

    /// Whether this caller is the local operator, by the kernel's word.
    fn is_local_operator(&self) -> bool {
        matches!(self.caller, Caller::Local { uid } if caller_allowed(uid, nix::unistd::geteuid().as_raw()))
    }

    /// [`Gate::admit`] with the attempt on record.
    async fn admit_recorded(&self, call: &ActionCall<'_>) -> Result<Arc<dyn Admission>, Refusal> {
        let now = now()?;
        let mut tx = begin_immediate(&self.pool).await.map_err(unavailable)?;
        let verdict = self.verify(&mut tx, &call.action, call.grant).await;
        match verdict {
            Ok(person) => {
                // A read is counted when it ends; a change is on record before it can happen.
                let pending = if call.action.proof() == Proof::Live {
                    None
                } else {
                    let (actor, actor_id) = self.caller.actor();
                    Some(
                        sqlx::query_scalar("INSERT INTO action_audit(surface,actor,actor_id,person_id,action_id,target_id,state,occurred_at) VALUES(?,?,?,?,?,?,'pending',?) RETURNING id")
                            .bind(self.surface.label())
                            .bind(actor)
                            .bind(actor_id)
                            .bind(person.as_deref())
                            .bind(call.action.id)
                            .bind(call.target.as_deref())
                            .bind(now)
                            .fetch_one(&mut *tx)
                            .await
                            .map_err(unavailable)?,
                    )
                };
                tx.commit().await.map_err(unavailable)?;
                if pending.is_some() {
                    // On record outside the database before the change can start: a roll back
                    // restores an older copy, and with it forgets the row just written.
                    self.log(
                        &call.action,
                        person.as_deref(),
                        call.target.as_deref(),
                        ("pending", ""),
                    );
                }
                Ok(Arc::new(Admitted {
                    gate: self.clone(),
                    action: call.action,
                    person,
                    pending,
                    unrecorded: false,
                    target: Mutex::new(call.target.clone()),
                    refused: Mutex::new(None),
                    finished: AtomicBool::new(false),
                }))
            }
            Err(refusal) => {
                // The commit also keeps the tombstone the key check writes for an expired key.
                self.record_refusal(tx, &call.action, call.target.as_deref(), refusal, now)
                    .await?;
                Err(refusal)
            }
        }
    }

    /// Commit and log a denied attempt through the same audit path for every caller.
    async fn record_refusal(
        &self,
        mut tx: Transaction<'static, Sqlite>,
        action: &ActionDef,
        target: Option<&str>,
        refusal: Refusal,
        now: i64,
    ) -> Result<(), Refusal> {
        let _ = self.refusal.set(refusal);
        let person = self.caller.person();
        let outcome = ("denied", refusal.code());
        self.count(&mut tx, action, person, target, outcome, now)
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        self.log(action, person, target, outcome);
        prune_if_due(&self.pool, now).await;
        Ok(())
    }

    /// Record a Publish removal denial for a native Console session, which cannot renew
    /// the web passkey window. Return true once the denial is on record.
    ///
    /// # Errors
    /// Returns [`Refusal::Unavailable`] on a database error.
    pub(crate) async fn refuse_native_console_unpublish(
        &self,
        action: &ActionDef,
        target: &str,
    ) -> Result<bool, Refusal> {
        let Caller::Session { person, token_hash } = &self.caller else {
            return Ok(false);
        };
        let native: Option<i64> = sqlx::query_scalar(concat!(
            "SELECT native_console FROM sessions WHERE token_hash=? AND ",
            crate::auth::primary_address!(),
            " AND user_id=? AND unlocked=1"
        ))
        .bind(token_hash)
        .bind(person)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        if native != Some(1) {
            return Ok(false);
        }
        let now = now()?;
        let tx = begin_immediate(&self.pool).await.map_err(unavailable)?;
        self.record_refusal(tx, action, Some(target), Refusal::NotPermitted, now)
            .await?;
        Ok(true)
    }

    /// Return the session's last passkey tap and admission deadline in Unix seconds.
    /// The embedded actor can recheck a shorter window without reading SQLite.
    ///
    /// # Errors
    /// Returns [`Refusal::NotPermitted`] when the session is gone or not a browser session, or
    /// [`Refusal::Unavailable`] on a database error.
    pub(crate) async fn session_window_times(&self) -> Result<(i64, i64), Refusal> {
        let Caller::Session { person, token_hash } = &self.caller else {
            return Err(Refusal::NotPermitted);
        };
        let row: Option<(i64, i64)> = sqlx::query_as(concat!(
            "SELECT fresh, expires FROM sessions WHERE token_hash=? AND ",
            crate::auth::primary_address!(),
            " AND user_id=? AND unlocked=1"
        ))
        .bind(token_hash)
        .bind(person)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let Some((fresh, expires)) = row else {
            return Err(Refusal::NotPermitted);
        };
        let deadline = fresh
            .saturating_add(self.admin_window.seconds())
            .min(expires);
        Ok((fresh, deadline))
    }

    /// The check itself, inside the caller's writer transaction. Returns the account the call
    /// acts for.
    async fn verify(
        &self,
        tx: &mut Transaction<'static, Sqlite>,
        action: &ActionDef,
        grant: &dyn Grant,
    ) -> Result<Option<String>, Refusal> {
        match &self.caller {
            Caller::Local { uid } => {
                if !caller_allowed(*uid, nix::unistd::geteuid().as_raw()) {
                    return Err(Refusal::NotPermitted);
                }
                if action.proof() == Proof::EachTime {
                    return Err(Refusal::Challenge(Challenge::APPROVE_ACTION));
                }
                // D400: no grant and no tap for ordinary actions. Record the owner.
                sqlx::query_scalar("SELECT id FROM users WHERE owner=1 ORDER BY id LIMIT 1")
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(unavailable)
            }
            Caller::Session { person, token_hash } => {
                let now = now()?;
                let live: bool = sqlx::query_scalar(concat!(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND ",
                    crate::auth::primary_address!(),
                    " AND user_id=? AND unlocked=1 AND expires>MAX(?,unixepoch()))"
                ))
                .bind(token_hash)
                .bind(person)
                .bind(now)
                .fetch_one(&mut **tx)
                .await
                .map_err(unavailable)?;
                // The grant is asked before the proof: a tap cannot help a person without one. A removed
                // account holds nothing, even if its session was left behind.
                if !live || !active(tx, person).await? || !grant.held(tx, person).await? {
                    return Err(Refusal::NotPermitted);
                }
                match action.proof() {
                    Proof::Live => {}
                    Proof::AdminWindow => {
                        let fresh = fresh_session_tx(
                            tx,
                            token_hash,
                            person,
                            now,
                            self.admin_window.seconds(),
                        )
                        .await
                        .map_err(unavailable)?;
                        if !fresh {
                            return Err(Refusal::Challenge(Challenge::RENEW_ADMIN_WINDOW));
                        }
                    }
                    // Spent only by that action's own bound ceremony (D336), never here.
                    Proof::EachTime => return Err(Refusal::Challenge(Challenge::APPROVE_ACTION)),
                }
                Ok(Some(person.clone()))
            }
            #[cfg(any(feature = "remote", test))]
            Caller::Key {
                auth,
                person,
                key_hash,
            } => {
                let approval = action.proof() == Proof::EachTime;
                let Some(scope) = action
                    .api_scope
                    .filter(|_| approval || action.key_callable())
                else {
                    return Err(Refusal::NotPermitted);
                };
                let holder = auth
                    .api_authorize_key_hash_tx(tx, key_hash, scope, None)
                    .await
                    .map_err(|_| Refusal::Unavailable)?;
                if holder.as_deref() != Some(person.as_str())
                    || !active(tx, person).await?
                    || !grant.held(tx, person).await?
                {
                    return Err(Refusal::NotPermitted);
                }
                if approval {
                    return Err(Refusal::Challenge(Challenge::APPROVE_ACTION));
                }
                Ok(Some(person.clone()))
            }
        }
    }

    /// Count one read or refusal in its row for this caller, action, target, outcome and minute.
    async fn count(
        &self,
        tx: &mut Transaction<'static, Sqlite>,
        action: &ActionDef,
        person: Option<&str>,
        target: Option<&str>,
        (state, result): (&str, &str),
        now: i64,
    ) -> Result<(), sqlx::Error> {
        let (actor, actor_id) = self.caller.actor();
        let minute = now - now.rem_euclid(60);
        // A target already counted this minute keeps its row; a new one only while there is room.
        let target = match target {
            Some(target) => sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM action_audit WHERE actor=? AND actor_id=? AND minute=? AND target_id=?) OR (SELECT COUNT(DISTINCT target_id) FROM action_audit WHERE actor=? AND actor_id=? AND minute=?)<?")
                .bind(actor)
                .bind(&actor_id)
                .bind(minute)
                .bind(target)
                .bind(actor)
                .bind(&actor_id)
                .bind(minute)
                .bind(COUNTED_TARGETS_PER_MINUTE)
                .fetch_one(&mut **tx)
                .await?
                .then_some(target),
            None => None,
        };
        sqlx::query("INSERT INTO action_audit(surface,actor,actor_id,person_id,action_id,target_id,state,result,occurred_at,completed_at,minute) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(actor,actor_id,minute,surface,action_id,COALESCE(target_id,''),state,result) WHERE minute IS NOT NULL DO UPDATE SET calls=calls+1,completed_at=excluded.completed_at")
            .bind(self.surface.label())
            .bind(actor)
            .bind(actor_id)
            .bind(person)
            .bind(action.id)
            .bind(target)
            .bind(state)
            .bind(result)
            .bind(now)
            .bind(now)
            .bind(minute)
            .execute(&mut **tx)
            .await
            .map(|_| ())
    }

    /// Count one abandoned read, in a transaction of its own.
    async fn count_abandoned(
        &self,
        action: &ActionDef,
        person: Option<&str>,
        target: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        let Ok(now) = now() else { return Ok(()) };
        let mut tx = begin_immediate(&self.pool).await?;
        self.count(
            &mut tx,
            action,
            person,
            target,
            ("failed", "abandoned"),
            now,
        )
        .await?;
        tx.commit().await
    }

    /// Log one admission or outcome with who acted and on what. The line survives a database
    /// restore; it names an account id and a validated target, never a secret or other input.
    fn log(
        &self,
        action: &ActionDef,
        person: Option<&str>,
        target: Option<&str>,
        (state, result): (&str, &str),
    ) {
        tracing::info!(
            action = action.id,
            surface = self.surface.label(),
            actor = self.caller.actor().0,
            person = person.unwrap_or_default(),
            target = target.unwrap_or_default(),
            state,
            result,
            "governed_action"
        );
    }
}

/// A call that passed the check, and the handle on its audit entry.
struct Admitted {
    /// The caller, asked again at every commit point.
    gate: Gate,
    /// The admitted action.
    action: ActionDef,
    /// The account the call acts for.
    person: Option<String>,
    /// The open row of a change; reads have none.
    pending: Option<i64>,
    /// The local operator's call on a database that could not be written: logged only.
    unrecorded: bool,
    /// The target as the handler resolved it.
    target: Mutex<Option<String>>,
    /// Set when a later check refused, so the entry says denied rather than failed.
    refused: Mutex<Option<Refusal>>,
    /// Set once [`Admission::finish`] has taken over the entry.
    finished: AtomicBool,
}

impl Drop for Admitted {
    /// A read has no row until it ends. One that was cancelled, or lost its connection, never
    /// reaches [`Admission::finish`], so it is counted here. A change already has its open row,
    /// which retention closes as `unfinished`.
    fn drop(&mut self) {
        if *self.finished.get_mut() || self.pending.is_some() || self.unrecorded {
            return;
        }
        // Without a runtime the process is ending and there is nothing left to write with.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (gate, action) = (self.gate.clone(), self.action);
        let person = self.person.take();
        let target = self
            .target
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        gate.log(
            &action,
            person.as_deref(),
            target.as_deref(),
            ("failed", "abandoned"),
        );
        runtime.spawn(async move {
            if gate
                .count_abandoned(&action, person.as_deref(), target.as_deref())
                .await
                .is_err()
            {
                tracing::warn!(
                    action = action.id,
                    "an action's audit entry could not be completed"
                );
            }
        });
    }
}

impl Admitted {
    /// Remember a later refusal for the audit entry and pass the answer on.
    fn note<T>(&self, verdict: Result<T, Refusal>) -> Result<(), Refusal> {
        verdict.map(|_| ()).inspect_err(|refusal| {
            let _ = self.gate.refusal.set(*refusal);
            *self
                .refused
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(*refusal);
        })
    }

    /// Write the outcome: complete the open row, or count a read. A refusal found after
    /// admission is counted like any other refusal, replacing the open row.
    async fn record(&self, state: &str, result: &str, now: i64) -> Result<(), sqlx::Error> {
        let target = self
            .target
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut tx = begin_immediate(&self.gate.pool).await?;
        match self.pending {
            Some(id) if state != "denied" => {
                sqlx::query("UPDATE action_audit SET state=?,result=?,target_id=?,completed_at=? WHERE id=? AND state='pending'")
                    .bind(state)
                    .bind(result)
                    .bind(target.as_deref())
                    .bind(now)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            pending => {
                if let Some(id) = pending {
                    sqlx::query("DELETE FROM action_audit WHERE id=? AND state='pending'")
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                }
                self.gate
                    .count(
                        &mut tx,
                        &self.action,
                        self.person.as_deref(),
                        target.as_deref(),
                        (state, result),
                        now,
                    )
                    .await?;
            }
        }
        tx.commit().await
    }
}

impl Admission for Admitted {
    fn person(&self) -> Option<&str> {
        self.person.as_deref()
    }

    fn surface(&self) -> Surface {
        self.gate.surface
    }

    fn name_target(&self, target: String) {
        *self
            .target
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(target);
    }

    fn note_refusal(&self, refusal: Refusal) {
        let _ = self.note::<()>(Err(refusal));
    }

    fn recheck<'a>(&'a self, grant: &'a dyn Grant) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(async move {
            // The local operator's identity is fixed for the connection; asking again needs no
            // database, which a recovery may be unable to write.
            if self.gate.is_local_operator() {
                return Ok(());
            }
            let mut tx = begin_immediate(&self.gate.pool)
                .await
                .map_err(unavailable)?;
            let verdict = self.gate.verify(&mut tx, &self.action, grant).await;
            tx.commit().await.map_err(unavailable)?;
            self.note(verdict)
        })
    }

    fn check<'a>(
        &'a self,
        tx: &'a mut Transaction<'static, Sqlite>,
        grant: &'a dyn Grant,
    ) -> Operation<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let verdict = self.gate.verify(tx, &self.action, grant).await;
            self.note(verdict)
        })
    }

    fn finish_read(&self) -> Operation<'_, Result<(), Refusal>> {
        Box::pin(async {
            let result = self.complete_outcome(Ok(())).await;
            if self.gate.is_local_operator() {
                return Ok(());
            }
            self.note(result)
        })
    }

    fn persist_restart_target(
        &self,
        target: String,
    ) -> Operation<'_, Result<Option<RestartAudit>, &'static str>> {
        self.name_target(target.clone());
        Box::pin(async move {
            let Some(row) = self.pending else {
                return Ok(None);
            };
            let audit = RestartAudit {
                row,
                admission: uuid::Uuid::new_v4().simple().to_string(),
            };
            let (_, actor) = self.gate.caller.actor();
            let actor_with_admission = format!("{actor}{}", restart_audit_suffix(&audit));
            let unavailable = |_| "the verified update audit target could not be saved";
            let mut writer = durable_audit_writer(&self.gate.pool)
                .await
                .map_err(unavailable)?;
            let saved = sqlx::query(
                "UPDATE action_audit SET target_id=?, actor_id=?
                 WHERE id=? AND action_id=? AND actor_id=? AND state='pending' AND minute IS NULL",
            )
            .bind(target)
            .bind(actor_with_admission)
            .bind(row)
            .bind(self.action.id)
            .bind(actor)
            .execute(&mut writer)
            .await
            .map_err(unavailable)?;
            if saved.rows_affected() != 1 {
                return Err("the pending update audit could not be found");
            }
            Ok(Some(audit))
        })
    }

    fn finish(&self, outcome: Result<(), &'static str>) -> Operation<'_, ()> {
        Box::pin(async move {
            let _ = self.complete_outcome(outcome).await;
        })
    }
}

/// The suffix binds one cross-process write while retaining the actor's original ID.
pub(crate) fn restart_audit_suffix(audit: &RestartAudit) -> String {
    // Actor IDs are unpadded base64url digests or decimal local UIDs, so '/' separates them.
    format!("/{}", audit.admission)
}

/// Open a fully synced audit writer for a switch that crosses a process or power loss.
pub(crate) async fn durable_audit_writer(
    pool: &SqlitePool,
) -> Result<SqliteConnection, sqlx::Error> {
    // The ordinary WAL pool uses NORMAL. The private switch receipt is synced separately.
    let options = pool
        .connect_options()
        .as_ref()
        .clone()
        .synchronous(SqliteSynchronous::Full);
    SqliteConnection::connect_with(&options).await
}

impl Admitted {
    /// Record the result. Only the successful-read path withholds a reply on failure.
    async fn complete_outcome(&self, outcome: Result<(), &'static str>) -> Result<(), Refusal> {
        if self.finished.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let refused = *self
            .refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (state, result) = match (outcome, refused) {
            (Ok(()), _) => ("complete", ""),
            (Err(_), Some(refusal)) => ("denied", refusal.code()),
            (Err(reason), None) => ("failed", reason),
        };
        let target = self
            .target
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        self.gate.log(
            &self.action,
            self.person.as_deref(),
            target.as_deref(),
            (state, result),
        );
        if self.unrecorded {
            return Ok(());
        }
        let now = now()?;
        // The effect has already happened or not; a lost record is reported, not retried.
        if let Err(error) = self.record(state, result, now).await {
            tracing::warn!(
                action = self.action.id,
                "an action's audit entry could not be completed"
            );
            return Err(unavailable(error));
        }
        prune_if_due(&self.gate.pool, now).await;
        Ok(())
    }
}

/// Apply the retention bounds to the action audit.
pub(crate) async fn prune(pool: &SqlitePool, now: i64) -> Result<(), sqlx::Error> {
    let mut tx = begin_immediate(pool).await?;
    sqlx::query("UPDATE action_audit SET state='failed',result='unfinished',completed_at=? WHERE state='pending' AND occurred_at<?")
        .bind(now)
        .bind(now.saturating_sub(PENDING_SECONDS))
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM action_audit WHERE occurred_at<?")
        .bind(now.saturating_sub(AUDIT_RETENTION_SECONDS))
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM action_audit WHERE minute IS NOT NULL AND state<>'denied' AND minute<=(SELECT minute FROM action_audit WHERE minute IS NOT NULL AND state<>'denied' ORDER BY minute DESC LIMIT 1 OFFSET ?)")
        .bind(COUNTED_READ_MAX_ROWS)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// One caller per interval wins the swap and prunes; a failed prune retries next interval.
async fn prune_if_due(pool: &SqlitePool, now: i64) {
    let last = LAST_PRUNE.load(Ordering::Acquire);
    if now < last.saturating_add(PRUNE_INTERVAL_SECONDS)
        || LAST_PRUNE
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let _ = prune(pool, now).await;
}

/// The server's clock for session expiry and audit times.
fn now() -> Result<i64, Refusal> {
    crate::runtime::unix_seconds().map_err(|_| Refusal::Unavailable)
}

/// Every storage failure of the check refuses without detail.
fn unavailable(_: sqlx::Error) -> Refusal {
    Refusal::Unavailable
}

/// Whether `person` is an account that has not been removed. Removal ends a person's sessions,
/// keys and roles in one transaction; this asks again at every check, so a credential or role that
/// was left behind (or ended after the call was admitted) still opens nothing (#643, #686).
async fn active(tx: &mut Transaction<'static, Sqlite>, person: &str) -> Result<bool, Refusal> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL)")
        .bind(person)
        .fetch_one(&mut **tx)
        .await
        .map_err(unavailable)
}

/// The check on its own, against the shipped schema.
#[cfg(test)]
#[path = "action_authority_tests.rs"]
mod tests;
