//! On-disk SQLite pools for tests: a fresh file switches to WAL before any pool opens it (#963).
//!
//! A pool's first `connect_with` runs the connect pragmas inside sqlx's acquire bound (30 s by
//! default). sqlx sends `journal_mode` before `synchronous`, so on a fresh file the switch to WAL
//! runs under SQLite's default `synchronous = FULL` and fsyncs the journal, the database and the
//! folder. On a build host busy writing other jobs' output each fsync waits for that writeback,
//! and TRAIN saw two dozen server tests fail at once with `PoolTimedOut` while opening their
//! database (t120, load about 32). None of those tests is about durability across a power cut.
//!
//! [`fresh_wal_without_sync`] switches the file to WAL on one plain connection with
//! `synchronous = OFF`, outside any pool. WAL is recorded in the file, so the pool that opens it
//! next finds it already in WAL: its own `journal_mode = WAL` pragma changes nothing and writes
//! nothing, and every pool connection keeps the `synchronous` it sets, as in production.
//! [`fresh_wal_pool`] is the one way tests open a WAL pool on disk: it does that switch, then
//! opens the caller's pool with the caller's options unchanged.
//!
//! Turned on by this crate's `sqlite` feature; only dev-dependencies enable it.

use std::path::Path;

use sqlx::{
    Connection, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteConnection, SqlitePoolOptions, SqliteSynchronous},
};

/// Create the SQLite file at `path` if it does not exist yet, and switch it to WAL without any
/// fsync, before a pool opens it.
///
/// Use [`fresh_wal_pool`] for a pool. Call this directly only where the pool is built by
/// product code (the server's `open_database` does, under `cfg(test)`). The connection is not a
/// pool connection, so no acquire bound applies to it. A file already in WAL is left as it is
/// (the pragma is a no-op there), so calling it again on a reopen is harmless.
///
/// # Errors
/// Returns the sqlx error when the file cannot be opened or switched to WAL.
pub async fn fresh_wal_without_sync(path: &Path) -> Result<(), sqlx::Error> {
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

/// Open a test pool in WAL mode on the file `options` names: switch the file with
/// [`fresh_wal_without_sync`], then `pool.connect_with(options)`.
///
/// Pass the pool and connect options exactly as the test would have passed them to
/// `connect_with`; nothing in them is changed, including their own `journal_mode` and
/// `synchronous`. Do not raise the acquire timeout to cover a slow first open: that open no
/// longer syncs.
///
/// # Errors
/// Returns the sqlx error from the switch or from opening the pool.
pub async fn fresh_wal_pool(
    pool: SqlitePoolOptions,
    options: SqliteConnectOptions,
) -> Result<SqlitePool, sqlx::Error> {
    fresh_wal_without_sync(options.get_filename()).await?;
    pool.connect_with(options).await
}
