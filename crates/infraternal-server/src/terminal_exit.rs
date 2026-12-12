//! Records a terminal's exit status when the browser ends it explicitly [55][91], #87.
//!
//! `terminal.end` asks the device to end a terminal and stores the status it
//! answers. [`record_status_on_writer`] runs the statement on the D379 writer
//! thread when the server has one, so it does not fight other sqlx writers for
//! SQLite's lock (#562), with an sqlx fallback for in-memory databases. Exit
//! notices relayed with terminal output went with the server terminal relay
//! (#893, D422 as amended, D491).
use crate::auth::Auth;
use infraternal_db::rusqlite::params;
use sqlx::SqlitePool;

/// Mark the session closed with its exit status, only while the login session is live.
const SQL_EXIT: &str = concat!(
    "UPDATE terminal_sessions SET closed_at=COALESCE(closed_at,unixepoch()),exit_status=? WHERE id=? AND user_id=? AND (exit_status IS NULL OR exit_status=?) AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND ",
    crate::auth::primary_address!(),
    " AND user_id=? AND unlocked=1 AND expires>unixepoch())"
);

/// Store a verified shell status for this account under its current login authority.
async fn record_status(
    pool: &SqlitePool,
    user: &str,
    token: &str,
    session: &[u8; 16],
    status: i32,
) -> Result<(), ()> {
    // The write and authority predicate serialize logout/ownership changes.
    // Transport Close never enters this path: disconnect is resumable.
    // A census can establish closure before saved status arrives. Fill an unknown
    // status once; conflicting later notices still cannot overwrite it.
    let changed = sqlx::query(SQL_EXIT)
        .bind(status)
        .bind(session.as_slice())
        .bind(user)
        .bind(status)
        .bind(crate::auth::hash(token))
        .bind(user)
        .execute(pool)
        .await
        .map_err(|_| ())?;
    if changed.rows_affected() != 1 {
        return Err(());
    }
    Ok(())
}

/// Persist an exit verified by the caller, including a detached terminal ended explicitly.
pub(crate) async fn record_status_on_writer(
    auth: &Auth,
    pool: &SqlitePool,
    user: &str,
    token: &str,
    session: &[u8; 16],
    status: i32,
) -> Result<(), ()> {
    let Some(db) = auth.database() else {
        return record_status(pool, user, token, session, status).await;
    };
    let (session, user, hash) = (*session, user.to_owned(), crate::auth::hash(token));
    let changed = db
        .write(move |tx| {
            Ok::<_, infraternal_db::Error>(tx.prepare_cached(SQL_EXIT)?.execute(params![
                status,
                session.as_slice(),
                user,
                status,
                hash,
                user,
            ])?)
        })
        .await
        .map_err(|_| ())?;
    if changed != 1 {
        return Err(());
    }
    Ok(())
}
