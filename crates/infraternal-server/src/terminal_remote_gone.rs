//! Closes a remote host's terminal row once the host reports its shell gone [#588].
//!
//! When a host reboots, its infraternal agent comes back without the terminal
//! shims, and an attach to one of the old sessions is answered with a final
//! `Close { code: 4404 }` (`CLOSE_SESSION_GONE`). Local rows are closed by the
//! census (`terminal_census`, #562); remote rows had no such writer, so a
//! dead remote row stayed `closed_at IS NULL` forever and the retention prune
//! (`terminal_session_prune`) never removed it.
//!
//! [`record_on_writer`] sets `closed_at` on that one row, exactly once, under
//! the same live login-session check the exit notice uses (`terminal_exit`).
//! The browser still gets the same final Close; only the database learns that
//! the session ended, so nothing the browser shows changes.

use crate::auth::Auth;
use infraternal_db::rusqlite::params;
use sqlx::SqlitePool;

/// Sets `closed_at` on one remote row, only while the login session is live.
///
/// The `closed_at IS NULL` guard makes the first report the only write, so a
/// repeat report keeps the first closure time and changes nothing. Local rows
/// (`remote_host_id IS NULL`) are excluded: the census owns them.
const SQL_GONE: &str = "UPDATE terminal_sessions SET closed_at=unixepoch() WHERE id=? AND user_id=? AND remote_host_id IS NOT NULL AND closed_at IS NULL AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND user_id=? AND unlocked=1 AND expires>unixepoch())";

/// Records that the remote session `session` is gone, on the D379 writer when
/// `auth` has one (#562), otherwise on `pool` (the in-memory test databases).
///
/// Returns `Ok(true)` when this call closed the row, `Ok(false)` when there was
/// nothing to close (a repeat, a local row, or no live login session), and
/// `Err(())` only when the database fails. The caller ignores the error: the
/// browser's Close is sent either way, and a row left open here is only a
/// missed prune, not a wrong view.
pub(crate) async fn record_on_writer(
    auth: &Auth,
    pool: &SqlitePool,
    user: &str,
    token: &str,
    session: &[u8; 16],
) -> Result<bool, ()> {
    let (session, user, hash) = (*session, user.to_owned(), crate::auth::hash(token));
    let closed = match auth.database() {
        Some(db) => {
            db.write(move |tx| {
                Ok::<_, infraternal_db::Error>(tx.prepare_cached(SQL_GONE)?.execute(params![
                    session.as_slice(),
                    user,
                    hash,
                    user,
                ])?)
            })
            .await
            .map_err(|_| ())?
                == 1
        }
        None => {
            sqlx::query(SQL_GONE)
                .bind(session.as_slice())
                .bind(&user)
                .bind(&hash)
                .bind(&user)
                .execute(pool)
                .await
                .map_err(|_| ())?
                .rows_affected()
                == 1
        }
    };
    Ok(closed)
}
/// How long an open row may wait for its host to report the shell before the
/// row counts as an abandoned reservation: longer than a permission lives (15
/// minutes) plus the time a node needs to create the shell and report it.
pub(crate) const RESERVATION_GRACE_SECONDS: i64 = 1_800;
/// Most rows closed by one report, so a huge backlog yields between reports.
const EXPIRE_BATCH: i64 = 500;

/// Closes open rows of `host` that its census does not list and that are older
/// than [`RESERVATION_GRACE_SECONDS`]: a direct permission records its row
/// before the node creates the shell (so the server path can attach to it), and
/// a permission nobody used would otherwise stay open forever, out of reach of
/// the retention prune. `live` is the host's own authoritative census; a shell
/// it lists is never touched, and a younger row may still be on its way. Returns
/// how many rows were closed.
///
/// # Errors
/// Reports a storage error; the next census tries again.
pub(crate) async fn expire_unreported(
    pool: &SqlitePool,
    host: uuid::Uuid,
    live: &[[u8; 16]],
    now: i64,
) -> Result<usize, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let candidates: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT id FROM terminal_sessions WHERE remote_host_id=? AND closed_at IS NULL \
         AND created_at<=? ORDER BY created_at LIMIT ?",
    )
    .bind(host.as_bytes().as_slice())
    .bind(now - RESERVATION_GRACE_SECONDS)
    .bind(EXPIRE_BATCH)
    .fetch_all(&mut *tx)
    .await?;
    let mut closed = 0;
    for id in candidates {
        if live.iter().any(|live| live.as_slice() == id.as_slice()) {
            continue;
        }
        closed += usize::try_from(
            sqlx::query(
                "UPDATE terminal_sessions SET closed_at=? WHERE id=? AND closed_at IS NULL",
            )
            .bind(now)
            .bind(&id)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        )
        .unwrap_or(0);
    }
    tx.commit().await?;
    Ok(closed)
}

/// Tests of the abandoned-reservation expiry.
#[cfg(test)]
#[path = "terminal_remote_gone_tests.rs"]
mod tests;
