//! Checks release-writer admission against the shared SQLite authority pool [5,198; #157].
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use infraternal_db::{Database, Error as DatabaseError, Options, rusqlite::Connection};
use infraternal_plugin_api::{Operation, SocketHost};
use infraternal_plugin_release::service::{ReleaseLookup, ReleaseService};
use infraternal_test_support::SocketTempDir;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

struct Lookup;
impl ReleaseLookup for Lookup {
    fn latest<'a>(
        &'a self,
        _channel: &'a str,
    ) -> Operation<'a, Result<serde_json::Value, &'static str>> {
        Box::pin(async { unreachable!("channel writes do not perform a lookup") })
    }
}
struct Host;
impl SocketHost for Host {
    fn user_id(&self) -> &'static str {
        "owner"
    }
    fn token_hash(&self) -> &'static str {
        "fixture-session-hash"
    }
    fn authorized<'a>(
        &'a self,
        op: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        op
    }
    fn fresh(&self, _now: i64) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
}
/// A held outside writer must leave authority reads on the shared reader pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_channel_writers_preserve_authority_read_capacity() {
    let folder = SocketTempDir::new("release.sqlite").unwrap();
    let path = folder.join("release.sqlite");
    let pool = Database::open(&path, Options::default()).await.unwrap();
    pool.write(|tx| -> Result<_, DatabaseError> {
        tx.execute_batch("CREATE TABLE plugin_settings(role TEXT,plugin TEXT,enabled INTEGER,settings TEXT NOT NULL DEFAULT '{}',PRIMARY KEY(role,plugin)); CREATE TABLE users(id TEXT,owner INTEGER,admin INTEGER NOT NULL DEFAULT 0); CREATE TABLE sessions(token_hash TEXT,user_id TEXT,unlocked INTEGER,expires INTEGER,fresh INTEGER,address TEXT); INSERT INTO users(id,owner) VALUES('owner',1); INSERT INTO sessions VALUES('fixture-session-hash','owner',1,unixepoch()+600,unixepoch(),NULL);")?;
        Ok(())
    }).await.unwrap();

    let authority_pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&path))
        .await
        .unwrap();
    let service = ReleaseService::new(authority_pool, Arc::new(pool.clone()), Arc::new(Lookup));
    let external = Connection::open(&path).unwrap();
    external.execute_batch("BEGIN IMMEDIATE").unwrap();
    let read_owner = || {
        pool.read(|tx| -> Result<i64, DatabaseError> {
            Ok(
                tx.query_row("SELECT owner FROM users WHERE id='owner'", [], |row| {
                    row.get(0)
                })?,
            )
        })
    };
    let control = tokio::time::timeout(Duration::from_secs(2), read_owner()).await;
    assert_eq!(control.unwrap().unwrap(), 1);

    let admitted = Arc::new(tokio::sync::Barrier::new(9));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let service = service.clone();
        let admitted = admitted.clone();
        tasks.spawn(async move {
            admitted.wait().await;
            service
                .call(
                    "release.channel.set",
                    br#"{"channel":"stable"}"#,
                    Some(&Host),
                )
                .await
        });
    }
    admitted.wait().await;
    // sleep: Give one release write time to reach SQLite's busy wait on the held lock.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    let authority = tokio::time::timeout(Duration::from_secs(2), read_owner()).await;
    println!(
        "RELEASE_POOL writers=8 external_writer_held=true authority_read_completed={} elapsed_ms={}",
        authority.is_ok(),
        started.elapsed().as_millis()
    );
    external.execute_batch("ROLLBACK").unwrap();
    while let Some(result) = tasks.join_next().await {
        result.unwrap().unwrap();
    }
    pool.close().await;
    assert_eq!(authority.unwrap().unwrap(), 1);
}
