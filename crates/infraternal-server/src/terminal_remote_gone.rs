//! Closes a remote device's terminal rows whose shell is gone or never came [#588].
//!
//! A direct permission records its row before the device creates the shell. A row
//! the device's census does not list and that is older than
//! [`RESERVATION_GRACE_SECONDS`] is closed by [`expire_unreported`], so the
//! retention prune (`terminal_session_prune`) can remove it. The close that once
//! came from a server-relayed attach answered "session gone" went with the server
//! terminal relay (#893, D422 as amended, D491).

use sqlx::SqlitePool;

/// How long an open row may wait for its host to report the shell before the
/// row counts as an abandoned reservation: longer than a permission lives (15
/// minutes) plus the time a node needs to create the shell and report it.
pub(crate) const RESERVATION_GRACE_SECONDS: i64 = 1_800;
/// Most rows closed by one report, so a huge backlog yields between reports.
const EXPIRE_BATCH: i64 = 500;

/// Woken whenever a reservation row is recorded for a direct permission, so a
/// host observer that is asleep on a quiet host re-reads its rows and arms the
/// deadline for the new one. One stored wake covers any number of reservations,
/// and a wake for another host's row only costs that host one cheap pass.
static RESERVED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Note that a reservation row was just recorded (see [`RESERVED`]).
#[cfg(any(feature = "mesh", test))]
pub(crate) fn reserved() {
    RESERVED.notify_waiters();
}

/// Resolves when a reservation is recorded after this call returned its future.
pub(crate) fn reservation_recorded() -> tokio::sync::futures::Notified<'static> {
    RESERVED.notified()
}

/// What one expiry pass did and when the next one is due.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Expiry {
    /// Rows closed by this pass.
    pub closed: usize,
    /// Unix second at which another pass could close something, if any open row
    /// could still age out or the batch limit left rows behind. A host that
    /// reports nothing new has no event to run the pass again, so the caller
    /// sleeps until this time.
    pub next: Option<i64>,
}

/// Closes open rows of `host` that its census does not list and that are older
/// than [`RESERVATION_GRACE_SECONDS`]: a direct permission records its row
/// before the node creates the shell (so the server path can attach to it), and
/// a permission nobody used would otherwise stay open forever, out of reach of
/// the retention prune. `live` is the host's own authoritative census; a shell
/// it lists is never touched, and a younger row may still be on its way.
///
/// Rows are walked oldest first in pages and live ones are skipped without
/// counting against the batch, so a host with many live old shells cannot hide
/// its abandoned newer rows behind them.
///
/// # Errors
/// Reports a storage error; the next census tries again.
pub(crate) async fn expire_unreported(
    pool: &SqlitePool,
    host: uuid::Uuid,
    live: &[[u8; 16]],
    now: i64,
) -> Result<Expiry, sqlx::Error> {
    let live: std::collections::HashSet<&[u8]> = live.iter().map(<[u8; 16]>::as_slice).collect();
    let cutoff = now - RESERVATION_GRACE_SECONDS;
    let mut tx = pool.begin().await?;
    let mut closed = 0;
    let mut after = (i64::MIN, Vec::<u8>::new());
    let mut more = false;
    loop {
        let page: Vec<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT id, created_at FROM terminal_sessions WHERE remote_host_id=? \
             AND closed_at IS NULL AND created_at<=? AND (created_at, id) > (?, ?) \
             ORDER BY created_at, id LIMIT ?",
        )
        .bind(host.as_bytes().as_slice())
        .bind(cutoff)
        .bind(after.0)
        .bind(&after.1)
        .bind(EXPIRE_BATCH)
        .fetch_all(&mut *tx)
        .await?;
        let Some((last, created)) = page.last().cloned() else {
            break;
        };
        after = (created, last);
        for (id, _) in &page {
            if live.contains(id.as_slice()) {
                continue;
            }
            if closed >= usize::try_from(EXPIRE_BATCH).unwrap_or(usize::MAX) {
                more = true;
                break;
            }
            closed += usize::try_from(
                sqlx::query(
                    "UPDATE terminal_sessions SET closed_at=? WHERE id=? AND closed_at IS NULL",
                )
                .bind(now)
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected(),
            )
            .unwrap_or(0);
        }
        if more {
            break;
        }
    }
    // The next row that can age out, so a quiet host is revisited on time.
    let youngest: Option<i64> = sqlx::query_scalar(
        "SELECT MIN(created_at) FROM terminal_sessions WHERE remote_host_id=? \
         AND closed_at IS NULL AND created_at>?",
    )
    .bind(host.as_bytes().as_slice())
    .bind(cutoff)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let next = if more {
        Some(now + 1)
    } else {
        youngest.map(|created| created + RESERVATION_GRACE_SECONDS + 1)
    };
    Ok(Expiry { closed, next })
}

/// Tests of the abandoned-reservation expiry.
#[cfg(test)]
#[path = "terminal_remote_gone_tests.rs"]
mod tests;
