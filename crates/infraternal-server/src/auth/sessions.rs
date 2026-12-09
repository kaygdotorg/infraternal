//! Sliding sessions, the admin window, provider diagnostics and transaction authority rechecks
//! [28]. Per-action taps are bound to one action in `action_tap` (D336).
//!
//! # The D379 pool (#473, slice 2)
//!
//! The session slide is a write on every authenticated request, the server's
//! hottest SQLite path. It is the first to move from sqlx to the rusqlite pool
//! (`infraternal-db`): the slide, its denial cleanup, the socket renewal, and
//! the two indexed session reads (`cookie_state`, `live_expiry`). On the pool:
//!
//! - The slide and its cleanup run as **one** closure on the pool's single
//!   writer thread: one hop instead of sqlx's two pool checkouts, and the
//!   `UPDATE … RETURNING` no longer races sqlx's other writers for SQLite's
//!   write lock with busy sleeps inside this process's pool.
//! - Every write commits through `COMMIT`, so the pool's WAL hook always runs
//!   and the WAL stays bounded. sqlx's `fetch_optional` on
//!   `UPDATE … RETURNING` never reached SQLite's auto-checkpoint, so this path
//!   used to grow the WAL without bound (J619). Background passes copy most
//!   of the log off the request path, but the log only rewinds when a pass
//!   finishes inside one gap between commits, which needs a gap longer than a
//!   checkpoint's fsync. So a steady stream of slides, paced or not, still
//!   reaches the pool's 8,000-page backstop: J696 measured that at 462 and
//!   737 slides/s on backup01, where about one slide in 4,000 checkpoints
//!   inline and takes 19–23 ms (sqlx defers a 180 ms checkpoint instead, and
//!   keeps a 100 MB log).
//! - The two reads run on the pool's read-only reader threads.
//!
//! When `Auth` has no pool (in-memory test databases, see
//! `open_session_database`), the same statements run on sqlx.
//!
//! # Read first, slide only when due (#559, J1151)
//!
//! Every authenticated HTTP route calls [`Auth::session`]. It used to run the
//! slide on every call, so each request queued on the pool's single writer
//! even when the deadline had moved a moment ago, and an unknown cookie cost
//! a write too (the slide that matched nothing, then the pending cleanup).
//! Now the session is first read on a reader thread, with the same columns
//! and the same liveness rule; the writer is taken only when
//!
//! - the session is live and unlocked and its slide is due: its deadline is
//!   more than a minute behind `now + SESSION` (the same rule a socket's
//!   renewal uses, [`Auth::renewal_due`]), or ahead of it after the clock
//!   stepped back. The slide is the same `UPDATE … RETURNING`, which checks
//!   liveness again under the writer, so a session revoked or expired between
//!   the read and the write is refused and never revived; or
//! - the token's pending login has expired, which is still deleted.
//!
//! What stays the same: a row past its deadline, a deleted (revoked) row and
//! a pending login on a full-session route are refused; the read starts a
//! fresh snapshot per call, so a revocation committed before the request is
//! seen at once; `fresh` (the admin window) is never written here. The only
//! change is that the idle deadline can be up to a minute earlier than with a
//! write per request, never later.
//! Everything else in this file, and every transaction that takes a sqlx
//! `Transaction` (`require_live_session_tx`, `insert_session`), stays on sqlx
//! until its callers move.
use super::{Auth, Error, Result, Row, SESSION, Serialize, hash};
use infraternal_db::rusqlite::{OptionalExtension, Transaction, params};
use std::sync::Arc;

/// The one definition of "a session of the primary address" (D478, #784), as a SQL condition
/// for `concat!`: `primary_address!()` is `address IS NULL`, and `primary_address!("s")` is
/// `s.address IS NULL` for a statement that names the table `s`.
///
/// While a move is open, every session of the old address is stamped with that address. Such a
/// session must authenticate nothing, whatever `Origin` it is sent with, and nothing may treat
/// it as live. So every statement that reads, joins or updates `sessions` (to authenticate a
/// caller, to check that a session is live, or to change one) includes this condition. Only the
/// move's own code, which stamps and unstamps sessions and hands an old one over, reads stamped
/// rows by their address. Deletes and inserts need no condition: they authenticate nothing.
///
/// `auth::session_query_guard_tests` scans the crate's source and fails when a statement on
/// `sessions` leaves this out, so a new query cannot quietly accept an old-address session.
macro_rules! primary_address {
    () => {
        "address IS NULL"
    };
    ($table:literal) => {
        concat!($table, ".address IS NULL")
    };
}
pub(crate) use primary_address;

/// The columns a `Session` is built from, shared by the read and the slide so
/// both return exactly the same row. A macro, so `concat!` can splice it into
/// each statement at compile time.
macro_rules! session_columns {
    () => {
        "user_id,device,fresh,expires,unlocked,(SELECT username FROM users WHERE id=sessions.user_id) AS username,(SELECT display_name FROM users WHERE id=sessions.user_id) AS display_name,(SELECT aaguid FROM passkeys WHERE id=sessions.passkey_id AND user_id=sessions.user_id) AS aaguid,(SELECT ready FROM recovery WHERE user_id=sessions.user_id) AS recovery_ready,(SELECT recovery_version=1 OR recovery_wrap_version=1 FROM users WHERE id=sessions.user_id) AS recovery_words_need_replacing,(SELECT CASE WHEN owner=1 THEN 2 WHEN admin=1 THEN 1 ELSE 0 END FROM users WHERE id=sessions.user_id) AS account_role"
    };
}
/// The read that comes first: the token's row, live or not, with its
/// deadline and lock state so `next_step` can judge it. Binds: token hash.
///
/// Every statement here that authenticates a session also requires
/// [`primary_address`]: a session of the old address of an open move (D478,
/// #784) is stamped with that address and authenticates nothing, whatever
/// `Origin` it is sent with. Only the move's handoff reads it, by its address.
const SQL_READ: &str = concat!(
    "SELECT ",
    session_columns!(),
    " FROM sessions WHERE token_hash=? AND ",
    primary_address!()
);
/// The session slide: extend a live, unlocked session by `SESSION` (or only
/// confirm a pending one) and return what the `Session` needs, in one
/// statement. Binds: new expiry, token hash, now, whether pending is allowed.
const SQL_SLIDE: &str = concat!(
    "UPDATE sessions SET expires=CASE WHEN unlocked=1 THEN ? ELSE expires END WHERE token_hash=? AND expires>? AND (unlocked=1 OR ?) AND ",
    primary_address!(),
    " RETURNING ",
    session_columns!()
);
/// Cleanup after a refused slide: drop the token's expired pending login.
/// Binds: token hash, now.
const SQL_DROP_EXPIRED_PENDING: &str =
    "DELETE FROM sessions WHERE token_hash=? AND unlocked=0 AND expires<=?";
/// The socket renewal: slide by `SESSION` from SQLite's own clock, only while
/// still live. Binds: `SESSION`, token hash, user.
const SQL_RENEW: &str = concat!(
    "UPDATE sessions SET expires=unixepoch()+?1 WHERE token_hash=?2 AND user_id=?3 AND unlocked=1 AND expires>unixepoch() AND expires<unixepoch()+?1 AND ",
    primary_address!()
);
/// A live row's cookie ordering and deadline. Binds: token hash, now.
const SQL_COOKIE_STATE: &str = concat!(
    "SELECT login_sequence,expires,unlocked FROM sessions WHERE token_hash=? AND expires>? AND ",
    primary_address!()
);
/// The indexed admission check requires a live, fully unlocked browser session.
const SQL_ADMISSION_SESSION: &str = concat!(
    "SELECT 1 FROM sessions WHERE token_hash=? AND unlocked=1 AND expires>? AND ",
    primary_address!()
);
/// A socket's live deadline. Binds: token hash, user, now.
const SQL_LIVE_EXPIRY: &str = concat!(
    "SELECT expires FROM sessions WHERE token_hash=? AND user_id=? AND unlocked=1 AND expires>? AND ",
    primary_address!()
);

/// The row `SQL_READ` and `SQL_SLIDE` return, read the same way from either
/// driver.
struct Slid {
    user_id: String,
    device: String,
    fresh: i64,
    /// The committed deadline, in Unix seconds.
    expires: i64,
    /// `false` for a login still waiting for the browser's local unlock.
    unlocked: bool,
    username: String,
    display_name: String,
    aaguid: Option<String>,
    recovery_ready: Option<i64>,
    recovery_words_need_replacing: bool,
    /// 0 for Member, 1 for Admin and 2 for Owner, from one indexed lookup.
    account_role: i64,
}

/// Slide the session on the pool's writer: the `UPDATE … RETURNING`, and when
/// it matched nothing, the expired-pending cleanup, in one transaction.
///
/// The token hash is unique, so the `RETURNING` yields at most one row, and
/// inside the pool's `BEGIN IMMEDIATE` the update is fully applied on the
/// first step. The cleanup only runs on denial, as before: a successful slide
/// stays one statement.
fn slide_on_pool(
    tx: &Transaction<'_>,
    token_hash: &str,
    now: i64,
    pending: bool,
) -> std::result::Result<Option<Slid>, infraternal_db::Error> {
    let row = tx
        .prepare_cached(SQL_SLIDE)?
        .query_row(params![now + SESSION, token_hash, now, pending], slid_row)
        .optional()?;
    if row.is_none() {
        tx.prepare_cached(SQL_DROP_EXPIRED_PENDING)?
            .execute(params![token_hash, now])?;
    }
    Ok(row)
}

/// Map one `session_columns!` row from the pool into a `Slid`.
fn slid_row(row: &infraternal_db::rusqlite::Row<'_>) -> infraternal_db::rusqlite::Result<Slid> {
    Ok(Slid {
        user_id: row.get("user_id")?,
        device: row.get("device")?,
        fresh: row.get("fresh")?,
        expires: row.get("expires")?,
        unlocked: row.get("unlocked")?,
        username: row.get("username")?,
        display_name: row.get("display_name")?,
        aaguid: row.get("aaguid")?,
        recovery_ready: row.get("recovery_ready")?,
        recovery_words_need_replacing: row.get("recovery_words_need_replacing")?,
        account_role: row.get("account_role")?,
    })
}

/// Map one `session_columns!` row from sqlx into a `Slid`.
fn slid_sqlx(row: &sqlx::sqlite::SqliteRow) -> Slid {
    Slid {
        user_id: row.get("user_id"),
        device: row.get("device"),
        fresh: row.get("fresh"),
        expires: row.get("expires"),
        unlocked: row.get("unlocked"),
        username: row.get("username"),
        display_name: row.get("display_name"),
        aaguid: row.get("aaguid"),
        recovery_ready: row.get("recovery_ready"),
        recovery_words_need_replacing: row.get("recovery_words_need_replacing"),
        account_role: row.get("account_role"),
    }
}

/// What `read_session` does after its first read of a token's row.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NextStep {
    /// The row read is live and needs no write: answer from it.
    Answer,
    /// Live and unlocked, with the slide due: run the slide on the writer,
    /// which checks liveness again and answers from its own row.
    Slide,
    /// The token's pending login has expired: delete it, then refuse.
    DropExpiredPending,
    /// Nothing to answer and nothing to clean up (no such row, an expired
    /// unlocked row, or a pending login on a full-session route): refuse.
    Refuse,
}

/// Judge a session row read at `now` (`expires`, `unlocked`), for a route
/// that accepts a pending login when `pending` is set.
///
/// The liveness rule is the slide's own `WHERE` clause (`expires>now AND
/// (unlocked=1 OR pending)`), and the cleanup rule is
/// `SQL_DROP_EXPIRED_PENDING`'s, so the read refuses and cleans up exactly
/// what the write-always path did. A pending login is never extended, so it
/// never needs the writer while it is live.
pub(super) fn next_step(expires: i64, unlocked: bool, now: i64, pending: bool) -> NextStep {
    if expires > now && (unlocked || pending) {
        if unlocked && slide_due(expires, now) {
            NextStep::Slide
        } else {
            NextStep::Answer
        }
    } else if !unlocked && expires <= now {
        NextStep::DropExpiredPending
    } else {
        NextStep::Refuse
    }
}

/// Whether a live, unlocked session's deadline needs the slide at `now`.
///
/// Due when the deadline is more than a minute behind a full session from
/// now (the socket renewal's rule, [`Auth::renewal_due`]), so a busy session
/// writes at most about once a minute instead of on every request. Also due
/// when it is ahead of a full session from now, which only happens after the
/// clock stepped back: the slide then pulls it back, as the write on every
/// request did, so a session read never leaves a deadline later than
/// `now + SESSION`.
fn slide_due(expires: i64, now: i64) -> bool {
    Auth::renewal_due(expires, now) || expires > now + SESSION
}

/// Authenticated browser device, including the last successful passkey verification.
#[derive(Serialize)]
pub struct Session {
    /// Public lifetime label; never grants authority and never enters browser storage.
    pub session_incarnation: String,
    pub recovery_words_need_replacing: bool,
    pub recovery_pending: Option<RecoveryPending>,
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub device: String,
    pub fresh: i64,
    pub passkey_provider: Option<&'static str>,
    /// Current owner authority, kept server-side and omitted from session JSON.
    #[serde(skip)]
    pub(crate) owner: bool,
    /// Whether the browser can offer People settings. Mutations recheck authority.
    pub(crate) people_admin: bool,
}
/// Publicly safe absolute cookie deadline and ordering value for one live session row.
pub(super) struct CookieState {
    pub login_sequence: i64,
    pub expires: i64,
    /// A pending cookie cannot retire the last working browser session.
    pub unlocked: bool,
}
/// Pending recovery discloses only its original deadline, including after bearer expiry.
#[derive(Serialize)]
pub struct RecoveryPending {
    pub ready_at: i64,
}
impl Session {
    /// The session is inside the browser's admin window that its tap started (D333).
    /// The one check every fresh-session route uses; a closed window is `Error::FreshRequired`
    /// (HTTP 428), never a plain denial, so the page can offer renewal (#563).
    pub(crate) fn require_admin_window(
        &self,
        window: &infraternal_plugin_api::AdminWindow,
        now: i64,
    ) -> Result<()> {
        if self.fresh > now || now.saturating_sub(self.fresh) >= window.seconds() {
            return Err(Error::FreshRequired);
        }
        Ok(())
    }
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Read the role and setup facts, with authority and account scoping in the same statement.
    /// No credential, recovery verifier or ciphertext is selected. Presence is not proof
    /// that the person still holds their recovery key; verification history is unavailable.
    pub(super) async fn account_summary(&self, token: &str, now: i64) -> Result<serde_json::Value> {
        let row = sqlx::query(concat!("SELECT users.id AS user_id,CASE WHEN users.owner=1 THEN 'owner' WHEN users.admin=1 THEN 'admin' ELSE 'member' END AS role,(SELECT COUNT(*) FROM passkeys WHERE user_id=users.id) AS passkeys,(users.recovery_hash<>'' AND EXISTS(SELECT 1 FROM wraps WHERE user_id=users.id AND kind='recovery')) AS recovery_set_up FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.unlocked=1 AND sessions.expires>? AND ", primary_address!("sessions")))
            .bind(hash(token)).bind(now).fetch_optional(&self.pool).await?.ok_or(Error::Denied)?;
        Ok(serde_json::json!({
            "user_id": row.get::<String, _>("user_id"),
            "session_incarnation": super::session_incarnation(token),
            "role": row.get::<String, _>("role"),
            "passkeys": row.get::<i64, _>("passkeys"),
            "recovery_set_up": row.get::<bool, _>("recovery_set_up"),
        }))
    }

    /// Authenticate a live, unlocked session and keep it sliding: its deadline
    /// moves to 30 days from now when the slide is due (at most about once a
    /// minute, see the module docs), never resurrecting an expired or revoked
    /// record. A request that needs no slide takes no write.
    pub async fn session(&self, token: &str, now: i64) -> Result<Session> {
        self.read_session(token, now, false).await
    }

    /// Restricted login cookies can read identity/wraps while awaiting local DEK unwrap.
    /// Reads never extend their five-minute expiry; expired rows are revoked here.
    pub async fn unlock_session(&self, token: &str, now: i64) -> Result<Session> {
        self.read_session(token, now, true).await
    }

    /// The shared body of `session` and `unlock_session`: read the token's
    /// row, then slide it only when the slide is due (or, with `pending`,
    /// also accept a still-live pending login, which is never extended), and
    /// build the `Session`. A refused read deletes the token's expired
    /// pending login and returns `Denied`. Runs on the D379 pool when `Auth`
    /// has one, else on sqlx (see the module docs, "Read first").
    async fn read_session(&self, token: &str, now: i64, pending: bool) -> Result<Session> {
        let now = self.session_time(now);
        let token_hash = hash(token);
        let read = self.read_session_row(&token_hash).await?;
        let step = read.as_ref().map_or(NextStep::Refuse, |row| {
            next_step(row.expires, row.unlocked, now, pending)
        });
        let row = match step {
            NextStep::Answer => read,
            // The slide repeats the liveness check under the writer and runs
            // the pending cleanup itself when it matches nothing, so a row
            // revoked since the read is refused here and never revived.
            NextStep::Slide => self.slide(token_hash, now, pending).await?,
            NextStep::DropExpiredPending => {
                self.drop_expired_pending(token_hash, now).await?;
                None
            }
            NextStep::Refuse => None,
        };
        let Some(row) = row else {
            return Err(Error::Denied);
        };
        let recovery_pending = if row.recovery_ready.is_some() {
            self.pending_recovery(&row.user_id, now)
                .await?
                .map(|ready_at| RecoveryPending { ready_at })
        } else {
            None
        };
        Ok(Session {
            session_incarnation: super::session_incarnation(token),
            recovery_words_need_replacing: row.recovery_words_need_replacing,
            recovery_pending,
            user_id: row.user_id,
            username: row.username,
            display_name: row.display_name,
            device: row.device,
            fresh: row.fresh,
            passkey_provider: provider_name(row.aaguid.as_deref()),
            owner: row.account_role == 2,
            people_admin: matches!(row.account_role, 1 | 2),
        })
    }

    /// The first, write-free step of `read_session`: the token's row, live
    /// or not, on a pool reader (a fresh snapshot per call) or on sqlx.
    async fn read_session_row(&self, token_hash: &str) -> Result<Option<Slid>> {
        if let Some(db) = &self.db {
            let token_hash = token_hash.to_owned();
            return Ok(db
                .read(move |tx| {
                    tx.prepare_cached(SQL_READ)?
                        .query_row(params![token_hash], slid_row)
                        .optional()
                        .map_err(infraternal_db::Error::from)
                })
                .await?);
        }
        let row = sqlx::query(SQL_READ)
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(slid_sqlx))
    }

    /// Run the slide (`SQL_SLIDE`, plus the pending cleanup when it matches
    /// nothing) on the pool's writer, or on sqlx without a pool.
    async fn slide(&self, token_hash: String, now: i64, pending: bool) -> Result<Option<Slid>> {
        #[cfg(test)]
        self.count_session_write();
        let row = match &self.db {
            Some(db) => {
                db.write(move |tx| slide_on_pool(tx, &token_hash, now, pending))
                    .await?
            }
            None => self.slide_on_sqlx(&token_hash, now, pending).await?,
        };
        if row.as_ref().is_some_and(|row| row.unlocked)
            && let Some(observer) = self.session_extended_observer.get()
        {
            observer();
        }
        Ok(row)
    }

    /// Delete the token's expired pending login (`SQL_DROP_EXPIRED_PENDING`,
    /// which checks the expiry again itself) on the writer or on sqlx.
    async fn drop_expired_pending(&self, token_hash: String, now: i64) -> Result<()> {
        #[cfg(test)]
        self.count_session_write();
        if let Some(db) = &self.db {
            return Ok(db
                .write(move |tx| {
                    tx.prepare_cached(SQL_DROP_EXPIRED_PENDING)?
                        .execute(params![token_hash, now])?;
                    Ok::<_, infraternal_db::Error>(())
                })
                .await?);
        }
        sqlx::query(SQL_DROP_EXPIRED_PENDING)
            .bind(token_hash)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// `slide_on_pool` on sqlx, for an `Auth` without the pool (in-memory
    /// test databases). Two statements on two checkouts, as before the port.
    async fn slide_on_sqlx(
        &self,
        token_hash: &str,
        now: i64,
        pending: bool,
    ) -> Result<Option<Slid>> {
        let row = sqlx::query(SQL_SLIDE)
            .bind(now + SESSION)
            .bind(token_hash)
            .bind(now)
            .bind(pending)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            // Successful sessions keep the original single write; cleanup runs only on denial.
            sqlx::query(SQL_DROP_EXPIRED_PENDING)
                .bind(token_hash)
                .bind(now)
                .execute(&self.pool)
                .await?;
            return Ok(None);
        };
        Ok(Some(slid_sqlx(&row)))
    }

    /// Read the live row's cookie deadline after an authenticated action has succeeded.
    /// The session read remains the only expiry write; this indexed lookup only returns the
    /// committed deadline needed for the persistent cookie's absolute Expires attribute.
    pub(super) async fn cookie_state(&self, token: &str, now: i64) -> Result<Option<CookieState>> {
        let now = self.session_time(now);
        let token_hash = hash(token);
        if let Some(db) = &self.db {
            return Ok(db
                .read(move |tx| {
                    tx.prepare_cached(SQL_COOKIE_STATE)?
                        .query_row(params![token_hash, now], |row| {
                            Ok(CookieState {
                                login_sequence: row.get("login_sequence")?,
                                expires: row.get("expires")?,
                                unlocked: row.get("unlocked")?,
                            })
                        })
                        .optional()
                        .map_err(infraternal_db::Error::from)
                })
                .await?);
        }
        let row = sqlx::query(SQL_COOKIE_STATE)
            .bind(token_hash)
            .bind(now)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| CookieState {
            login_sequence: row.get("login_sequence"),
            expires: row.get("expires"),
            unlocked: row.get("unlocked"),
        }))
    }

    /// Return a session's budget key only while its cookie has live authority.
    /// This indexed read leaves expiry, pending login state and recovery untouched.
    /// `hold` stays alive until the read finishes so cancelled requests cannot
    /// outlive their concurrency permits (#630).
    pub(crate) async fn admission_session(
        &self,
        token: &str,
        now: i64,
        hold: impl Send + 'static,
    ) -> Result<Option<String>> {
        let now = self.session_time(now);
        let token_hash = hash(token);
        let live: Option<i64> = if let Some(db) = &self.db {
            let token_hash = token_hash.clone();
            db.read(move |tx| {
                let _hold = &hold;
                tx.prepare_cached(SQL_ADMISSION_SESSION)?
                    .query_row(params![token_hash, now], |row| row.get(0))
                    .optional()
                    .map_err(infraternal_db::Error::from)
            })
            .await?
        } else {
            let _hold = hold;
            sqlx::query_scalar(SQL_ADMISSION_SESSION)
                .bind(&token_hash)
                .bind(now)
                .fetch_optional(&self.pool)
                .await?
        };
        Ok(live.map(|_| token_hash))
    }

    /// Activate only a still-live pending cookie after the browser confirms successful unwrap.
    /// A retry for the same live incarnation succeeds without extending its deadline. The
    /// browser uses this when the activation reply gets lost. The server never receives the DEK.
    pub async fn unlock_finish(&self, token: &str, transaction: &str, now: i64) -> Result<()> {
        require_pending_transaction(token, transaction)?;
        let now = self.session_time(now);
        let changed = sqlx::query(concat!("UPDATE sessions SET expires=CASE WHEN unlocked=0 THEN ? ELSE expires END,unlocked=1 WHERE token_hash=? AND ", crate::auth::primary_address!(), " AND expires>?"))
            .bind(now + SESSION).bind(hash(token)).bind(now).execute(&self.pool).await?.rows_affected();
        if changed != 1 {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Failed local unwrap may revoke only the exact still-pending login from this page.
    pub(super) async fn logout_pending(&self, token: &str, transaction: &str) -> Result<()> {
        require_pending_transaction(token, transaction)?;
        let changed = sqlx::query("DELETE FROM sessions WHERE token_hash=? AND unlocked=0")
            .bind(hash(token))
            .execute(&self.pool)
            .await?
            .rows_affected();
        if changed != 1 {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Authenticate a device inside the live window that its last passkey tap started (D423).
    pub async fn fresh_session(&self, token: &str, now: i64) -> Result<Session> {
        let session = self.session(token, now).await?;
        session.require_admin_window(&self.admin_window, now)?;
        Ok(session)
    }

    /// Revoke the presented bearers that belong to the signed-in account, and no others (#285).
    ///
    /// The account is the owner of the selected (newest) session cookie. If that bearer no longer
    /// resolves (a replayed logout, or a session revoked meanwhile), the browser is already logged
    /// out and nothing is deleted: the remaining bearers may belong to someone else. Only when no
    /// cookie is selected (an ambiguous ordering) is the account the one that all live presented
    /// bearers share; bearers of more than one account then refuse the logout with nothing deleted.
    /// A browser may hold another account's cookie, and logging out here must never end that session.
    /// Return the extension profiles those committed revocations removed.
    pub async fn logout_presented(
        &self,
        selected: Option<&str>,
        tokens: &[&str],
    ) -> Result<Vec<String>> {
        let Some(account) = self.logout_account(selected, tokens).await? else {
            return Ok(Vec::new());
        };
        let extension_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        for token in tokens {
            self.revoke_session(token, Some(&account), Some(extension_ids.clone()))
                .await?;
        }
        let mut extension_ids = extension_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(std::mem::take(&mut *extension_ids))
    }

    /// The account a logout acts for, or `None` when its selected bearer is already gone; see
    /// `logout_presented`.
    async fn logout_account(
        &self,
        selected: Option<&str>,
        tokens: &[&str],
    ) -> Result<Option<String>> {
        if let Some(selected) = selected {
            // Never infer an account from the other bearers once a cookie was selected (#285).
            return Ok(sqlx::query_scalar::<_, String>(concat!(
                "SELECT user_id FROM sessions WHERE token_hash=? AND ",
                crate::auth::primary_address!()
            ))
            .bind(hash(selected))
            .fetch_optional(&self.pool)
            .await?);
        }
        let mut owners = Vec::new();
        for token in tokens {
            if let Some(user) = sqlx::query_scalar::<_, String>(concat!(
                "SELECT user_id FROM sessions WHERE token_hash=? AND ",
                crate::auth::primary_address!()
            ))
            .bind(hash(token))
            .fetch_optional(&self.pool)
            .await?
                && !owners.contains(&user)
            {
                owners.push(user);
            }
        }
        match owners.as_slice() {
            [only] => Ok(Some(only.clone())),
            _ => Err(Error::Denied),
        }
    }

    /// Have `observer` told whenever sign-ins end (a logout, a person's removal, a
    /// recovery), once per server; a second registration is ignored (#580).
    pub(crate) fn on_sign_out(&self, observer: super::SessionObserver) {
        let _ = self.sign_out_observer.set(observer);
    }

    /// Tell the direct-session engine when activity extends a live sign-in.
    /// Only the direct lane registers this observer.
    #[cfg(feature = "remote")]
    pub(crate) fn on_session_extended(&self, observer: super::SessionObserver) {
        let _ = self.session_extended_observer.set(observer);
    }

    /// Tell the observer that sign-ins ended outside a logout (a person's
    /// removal or a recovery), after the change committed.
    pub(crate) fn sessions_ended(&self) {
        if let Some(observer) = self.sign_out_observer.get() {
            observer();
        }
    }

    /// Revoke the current session immediately.
    pub async fn logout(&self, token: &str) -> Result<()> {
        self.revoke_session(token, None, None).await
    }

    /// Delete one session by bearer, only within `account` when given, and publish the revocation.
    /// Report profile IDs only after the same session deletion commits.
    async fn revoke_session(
        &self,
        token: &str,
        account: Option<&str>,
        extension_ids: Option<Arc<std::sync::Mutex<Vec<String>>>>,
    ) -> Result<()> {
        let session_hash = hash(token);
        let account = account.map(str::to_owned);
        let revocations = self.revocations.clone();
        let sign_out_observer = self.sign_out_observer.clone();
        let extension_profiles = self.extension_profiles.clone();
        // Pool waiters remain cancellable. Only work that already owns a connection
        // is detached, so the pool also bounds unfinished logout tasks.
        let mut connection = self.pool.acquire().await?;
        // RETURNING binds the affected account to the committed deletion in one statement.
        // A separate lookup could race recovery or another logout and lose its scope.
        // Drain through statement completion before acknowledging/publishing: a single-row
        // RETURNING read can hide a deferred commit refusal. The unique hash bounds this
        // result to one row, so draining cannot collect an unbounded account list.
        super::committed::run(Box::pin(async move {
            // Keep connection ownership through publication. Returning it to the pool
            // also fences the notification, even after the requesting future is gone.
            let mut users: Vec<String> = sqlx::query_scalar(
                "DELETE FROM sessions WHERE token_hash=? AND (?2 IS NULL OR user_id=?2) RETURNING user_id",
            )
            .bind(&session_hash)
            .bind(&account)
            .fetch_all(&mut *connection)
            .await?;
            if let Some(user) = users.pop() {
                let revoked = extension_profiles.revoke_session(&session_hash);
                if let Some(extension_ids) = extension_ids {
                    extension_ids.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend(revoked);
                }
                if let Some(observer) = sign_out_observer.get() {
                    observer();
                }
                revocations.publish(&user, Some(session_hash));
            }
            Ok(())
        }))
        .await
    }

    /// Wake live sockets on committed revocation without periodic idle database polling.
    pub(crate) fn revocation_events(&self, user: &str) -> super::AccountSubscription {
        self.revocations.subscribe(user)
    }

    /// The latest wall time this process has seen for browser sessions and review receipts.
    ///
    /// A host clock set back never extends a session or a receipt. The floor lives in memory
    /// only. After a genuine wrong-future reading is corrected, sessions whose deadline lies
    /// before the wrong time stay refused until the server restarts, and a passkey sign-in
    /// still works when the wrong reading was under a session lifetime. This is deliberate:
    /// a persisted floor would make the same mistake permanent. API keys use a separate clock.
    ///
    /// Floored: every `Auth` session lookup (`read_session`, `cookie_state`,
    /// `admission_session`, `unlock_finish`, `recovery_cancel`, key list and revoke) and review
    /// receipts. Not floored, by design: lookups outside `auth/` that hold no `Auth` (terminal
    /// writer claim, socket authority, host add and removal, preferred accounts, governed
    /// actions). They use SQLite's real clock, so after a set-back clock they may still accept a
    /// session that the floored lookups refuse. This is an accepted limit (#741).
    pub(super) fn session_time(&self, now: i64) -> i64 {
        now.max(
            self.session_clock_floor
                .fetch_max(now, std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Forget the floors so a test can step the clock back on one `Auth`, as a restart would.
    #[cfg(test)]
    pub(super) fn reset_clock_floors(&self) {
        self.session_clock_floor
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.key_clock_floor
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether a live session read at `now` with this `expiry` is due for its
    /// at-most-once-a-minute slide. Only ever asked after a read proved it live.
    /// Sockets (`websocket.rs`) and HTTP session reads (`slide_due`) share it,
    /// so both kinds of activity keep a session alive the same way.
    pub(crate) fn renewal_due(expiry: i64, now: i64) -> bool {
        expiry < now + SESSION - 60
    }

    /// Slide an active socket's session forward by a full session, off the
    /// read path (#240). The future owns everything it needs, so the caller
    /// can run it without holding the socket's frame. It reads the clock
    /// when the UPDATE runs, and `expires>now` keeps it from extending a
    /// session that ended, or reviving one that was revoked (deleted), while
    /// it waited. The write may wait on SQLite's busy timeout behind another
    /// writer; the caller bounds how many of these run at once. Its outcome is
    /// not reported: a failed or skipped renewal is retried on a later frame,
    /// and the socket's own reads still see the old, still-valid expiry.
    /// `hold` is dropped when the renewal ends or is dropped; the caller uses
    /// it to return its bounds. The task is boxed as an `Operation` so spawning
    /// it reuses the task code already compiled for plugin node work (D243).
    pub(crate) fn renewal(
        &self,
        token: &str,
        user: &str,
        hold: impl Send + 'static,
    ) -> infraternal_plugin_api::Operation<'static, ()> {
        let pool = self.pool.clone();
        let db = self.db.clone();
        let token_hash = hash(token);
        let user = user.to_owned();
        let extended = self.session_extended_observer.get().cloned();
        Box::pin(async move {
            let _hold = hold;
            // SQLite's own clock, read when the statement runs: a renewal that
            // waited behind a writer judges the session at that moment.
            let changed = if let Some(db) = db {
                db.write(move |tx| {
                    Ok::<_, infraternal_db::Error>(
                        tx.prepare_cached(SQL_RENEW)?
                            .execute(params![SESSION, token_hash, user])?
                            > 0,
                    )
                })
                .await
                .unwrap_or(false)
            } else {
                sqlx::query(SQL_RENEW)
                    .bind(SESSION)
                    .bind(token_hash)
                    .bind(user)
                    .execute(&pool)
                    .await
                    .is_ok_and(|result| result.rows_affected() > 0)
            };
            if changed && let Some(observer) = extended {
                observer();
            }
        })
    }

    /// Read a socket's actual deadline without sliding it during idle checks.
    /// `hold` stays with the SELECT future until it completes, even if the
    /// caller's wait expires. Pool return and health checks may finish afterward.
    pub(crate) fn live_expiry(
        &self,
        token: &str,
        user: &str,
        now: i64,
        hold: impl Send + 'static,
    ) -> impl std::future::Future<Output = Result<i64>> + Send + 'static {
        self.live_expiry_for_hash(hash(token), user, now, hold)
    }

    /// Check the originating web session without storing its bearer with a browser profile.
    pub(super) fn live_expiry_for_hash(
        &self,
        token_hash: String,
        user: &str,
        now: i64,
        hold: impl Send + 'static,
    ) -> impl std::future::Future<Output = Result<i64>> + Send + 'static {
        let pool = self.pool.clone();
        let db = self.db.clone();
        let user = user.to_owned();
        #[cfg(test)]
        let reads = self.authority_reads.clone();
        async move {
            #[cfg(test)]
            {
                *reads.lock().unwrap().entry(user.clone()).or_default() += 1;
            }
            let _hold = hold;
            let expires: Option<i64> = if let Some(db) = db {
                db.read(move |tx| {
                    tx.prepare_cached(SQL_LIVE_EXPIRY)?
                        .query_row(params![token_hash, user, now], |row| row.get(0))
                        .optional()
                        .map_err(infraternal_db::Error::from)
                })
                .await?
            } else {
                sqlx::query_scalar(SQL_LIVE_EXPIRY)
                    .bind(token_hash)
                    .bind(user)
                    .bind(now)
                    .fetch_optional(&pool)
                    .await?
            };
            expires.ok_or(Error::Denied)
        }
    }
}

/// Transaction-local authority check shared by the two database drivers.
const SQL_REQUIRE_LIVE_TX: &str = concat!(
    "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND user_id=? AND unlocked=1 \
     AND expires>MAX(?,unixepoch()) AND ",
    primary_address!(),
    ")"
);

/// Require a live and unlocked session inside the workspace read or write transaction.
#[cfg(feature = "secrets")]
pub(crate) fn require_live_session_rusqlite(
    tx: &Transaction<'_>,
    token_hash: &str,
    user: &str,
    now: i64,
) -> Result<()> {
    let live: bool = tx
        .prepare_cached(SQL_REQUIRE_LIVE_TX)
        .map_err(infraternal_db::Error::from)?
        .query_row(params![token_hash, user, now], |row| row.get(0))
        .map_err(infraternal_db::Error::from)?;
    if !live {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Check, inside the caller's writer transaction, that this session is still live and unlocked
/// by both the caller's clock and SQLite's.
///
/// This grants no per-action authority and checks no tap age. A change that needs a tap verifies
/// its own ceremony, bound to that one action, before calling this (D336). For example, a key
/// approval verifies the passkey ceremony `device_approve_start` bound to its code. This check
/// only makes a logout or expiry that committed first refuse the change.
pub(crate) async fn require_live_session_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    token_hash: &str,
    user: &str,
    now: i64,
) -> Result<()> {
    let live: bool = sqlx::query_scalar(SQL_REQUIRE_LIVE_TX)
        .bind(token_hash)
        .bind(user)
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
    if !live {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Insert a session row with its login sequence inside the caller's transaction.
pub(super) async fn insert_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    token: &str,
    user: &str,
    device: &str,
    now: i64,
    passkey_id: Option<&str>,
) -> Result<()> {
    let login_sequence: i64 = sqlx::query_scalar(
        "UPDATE session_login_sequence SET value=value+1 WHERE singleton=1 AND value<9223372036854775807 RETURNING value",
    )
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,passkey_id,login_sequence) VALUES (?,?,?,?,?,?,?)")
        .bind(hash(token))
        .bind(user)
        .bind(device)
        .bind(now + SESSION)
        .bind(now)
        .bind(passkey_id)
        .bind(login_sequence)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Domain separation keeps this page-memory id distinct from the `HttpOnly` cookie and its stored hash.
/// It also lets the same page resolve a lost activation reply.
pub(super) fn pending_transaction(token: &str) -> String {
    hash(&format!("infraternal/unlock/v1|{token}"))
}
/// Match a page’s login transaction to the selected cookie before using that session.
pub(super) fn require_pending_transaction(token: &str, transaction: &str) -> Result<()> {
    let expected = pending_transaction(token);
    if transaction.len() != expected.len()
        || !openssl::memcmp::eq(transaction.as_bytes(), expected.as_bytes())
    {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Best-effort names, not attested provider claims, from the community-maintained list:
/// <https://github.com/passkeydeveloper/passkey-authenticator-aaguids/blob/main/aaguid.json>
/// Retrieved 2026-10-07. Unlisted/redacted values stay unlabeled; never guess from the browser.
pub(super) fn provider_name(aaguid: Option<&str>) -> Option<&'static str> {
    match aaguid? {
        "bada5566-a7aa-401f-bd96-45619a55120d" => Some("1Password"),
        "dd4ec289-e01d-41c9-bb89-70fa845d4bf2" => Some("iCloud Keychain"),
        "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" => Some("Google Password Manager"),
        "d548826e-79b4-db40-a3d8-11116f7e8349" => Some("Bitwarden"),
        "08987058-cadc-4b81-b6e1-30de50dcbe96"
        | "9ddd1817-af5a-4672-a2b9-3e3dd95000a9"
        | "6028b017-b1d4-4c02-b4b3-afcdafc96bb2" => Some("Windows Hello"),
        _ => None,
    }
}
