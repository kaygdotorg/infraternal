//! Records a terminal session that its device reported ended, and sends the
//! account's "command finished" notification (#893, #770, D422 as amended, D491).
//!
//! The server no longer relays terminals, so it no longer sees a program exit.
//! The device reports each session that left its census with one
//! `terminal.session.ended` Event: the session id and a `retired` bit, never an
//! exit status (D475; owner answer 2026-12-12, "Devices report";
//! contracts/wire.md). The link's actor drops a report whose session its latest
//! census still lists, then hands the rest here through
//! [`crate::embedded::EmbeddedAgent::session_ends`].
//!
//! [`record_and_notify`] does two things:
//!
//! - It closes the session's open row, scoped to the device that sent the
//!   report (`remote_host_id`, or no host for the server's own embedded link).
//!   Without it, a remote row the census stops listing stays open until it is
//!   older than the 30-minute reservation grace
//!   (`terminal_remote_gone::expire_unreported`).
//! - When the program ended by itself (`retired` is false), it notifies the
//!   row's account. The census arrives first and may already have closed the
//!   row (the server's own rows close on the census at once), so the
//!   notification does not depend on this write. It needs a row of this device
//!   that is open or was closed in the last [`REPORT_WINDOW_SECONDS`]. A repeat
//!   is quiet because [`crate::push::Push::command_finished`] remembers the
//!   sessions it already announced.
//!
//! During an update switch the row write is skipped ([`crate::update_activity::frozen`]),
//! like every other terminal-row write; the census closes the row later. The
//! notification still goes out.
//!
//! **Cost.** One indexed `UPDATE` and, for an ordinary end, one primary-key
//! `SELECT` in a single transaction per ended session. Nothing runs while no
//! session ends.
use crate::embedded::SessionEnd;
use sqlx::SqlitePool;

/// How long after a row closed a device's report of that end may still notify.
/// The report follows the census that closed the row on the same ordered lane,
/// so it normally lands within a second. The bound only stops a late or replayed
/// report from announcing a long-finished command.
const REPORT_WINDOW_SECONDS: i64 = 600;

/// Close the row only while it is open and belongs to the reporting device.
const SQL_CLOSE: &str = "UPDATE terminal_sessions SET closed_at=? WHERE id=? AND remote_host_id IS ? AND closed_at IS NULL";

/// The account of this device's row, while it is open or closed only recently.
const SQL_ACCOUNT: &str = "SELECT user_id FROM terminal_sessions WHERE id=? AND remote_host_id IS ? AND (closed_at IS NULL OR closed_at>=?)";

/// What one report did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    /// The report closed an open row, so session lists need a refresh.
    pub(crate) closed: bool,
    /// The account to tell that its command finished, if any.
    pub(crate) finished_for: Option<String>,
}

/// Apply one device report to storage. `host` is the reporting device, or
/// `None` for the server's own embedded link; `now` is the Unix second.
/// `frozen` is [`crate::update_activity::frozen`], passed in so tests never
/// touch that process-wide flag.
///
/// # Errors
/// Reports a storage error. The report is then lost, which costs one
/// notification at most: the census still retires the row.
pub(crate) async fn record(
    pool: &SqlitePool,
    host: Option<uuid::Uuid>,
    end: SessionEnd,
    now: i64,
    frozen: bool,
) -> Result<Recorded, sqlx::Error> {
    let host = host.map(|host| host.as_bytes().to_vec());
    let mut tx = pool.begin().await?;
    let closed = if frozen {
        false
    } else {
        sqlx::query(SQL_CLOSE)
            .bind(now)
            .bind(end.id.as_slice())
            .bind(host.as_deref())
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 1
    };
    let finished_for = if end.retired {
        None
    } else {
        sqlx::query_scalar::<_, String>(SQL_ACCOUNT)
            .bind(end.id.as_slice())
            .bind(host.as_deref())
            .bind(now.saturating_sub(REPORT_WINDOW_SECONDS))
            .fetch_optional(&mut *tx)
            .await?
    };
    tx.commit().await?;
    Ok(Recorded {
        closed,
        finished_for,
    })
}

/// [`record`], then the "command finished" notification when one is due.
/// Returns whether a row closed, so the caller can refresh session lists.
/// A storage error is logged without the session id and returns false.
pub(crate) async fn record_and_notify(
    pool: &SqlitePool,
    push: Option<&crate::push::Push>,
    host: Option<uuid::Uuid>,
    end: SessionEnd,
    now: i64,
) -> bool {
    let Ok(recorded) = record(pool, host, end, now, crate::update_activity::frozen()).await else {
        tracing::warn!("could not record a session a device reported ended");
        return false;
    };
    if let (Some(push), Some(user)) = (push, recorded.finished_for.as_deref()) {
        push.command_finished(user, end.id, now);
    }
    recorded.closed
}

/// Storage rules for device reports: scope, notification window, update freeze.
#[cfg(test)]
#[path = "terminal_device_end_tests.rs"]
mod tests;
