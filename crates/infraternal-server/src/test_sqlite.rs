//! Test-only setup for on-disk SQLite databases (#963).
//!
//! A pool's first `connect_with` runs the connect pragmas inside sqlx's acquire bound (30 s).
//! sqlx sends `journal_mode` before `synchronous`, so on a fresh file the switch to WAL runs under
//! SQLite's default `synchronous = FULL` and fsyncs the journal, the database and the folder.
//! On a build host busy writing other jobs' output each fsync waits for that writeback, and
//! TRAIN saw 24 server tests fail at once with `PoolTimedOut` while opening their database
//! (t120, load about 32). None of those tests is about durability across a power cut.
//!
//! [`fresh_wal_without_sync`] switches the new file to WAL on one plain connection with
//! `synchronous = OFF`, outside any pool. WAL is recorded in the file, so the pool that opens it
//! next finds it already in WAL: its own `journal_mode = WAL` pragma changes nothing and writes
//! nothing, and every later connection keeps its own `synchronous` setting, as in production.

use std::path::Path;

use sqlx::{
    Connection,
    sqlite::{SqliteConnectOptions, SqliteConnection, SqliteSynchronous},
};

/// Create the SQLite file at `path` (if it does not exist yet) and switch it to WAL without
/// any fsync, before a test opens its pool on it.
///
/// Call it right before the pool's `connect_with`, or before `open_database`. The connection is
/// not a pool connection, so no acquire bound applies to it. An existing WAL file is left as it
/// is (the pragma is a no-op there).
///
/// # Errors
/// Returns the sqlx error when the file cannot be opened or switched to WAL.
pub(crate) async fn fresh_wal_without_sync(path: &Path) -> Result<(), sqlx::Error> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .synchronous(SqliteSynchronous::Off);
    let mut connection = SqliteConnection::connect_with(&options).await?;
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode = WAL")
        .fetch_one(&mut connection)
        .await?;
    if mode != "wal" {
        return Err(sqlx::Error::Protocol(format!(
            "test database stayed in journal mode {mode}"
        )));
    }
    connection.close().await
}
