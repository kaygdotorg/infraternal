//! Startup migrates the auth database and keeps checksum validation strict (D347, D379).
use super::*;

/// One in-memory database on a single connection, so every query sees the same schema.
async fn database() -> SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap()
}

/// An HTTPS loopback origin can specify the default port explicitly.
#[tokio::test]
async fn loopback_https_origin_with_explicit_port_initializes_auth() {
    let pool = database().await;
    Auth::new(pool, "localhost", "https://localhost:443")
        .await
        .unwrap();
}

/// Startup migrates a WAL database on the D379 writer and refuses a changed checksum there.
#[tokio::test]
async fn wal_startup_migrates_on_the_shared_writer() {
    let folder = infraternal_test_support::SocketTempDir::new("migration.sqlite").unwrap();
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(folder.join("migration.sqlite"))
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = infraternal_test_support::sqlite::fresh_wal_pool(
        sqlx::sqlite::SqlitePoolOptions::new(),
        options,
    )
    .await
    .unwrap();
    let auth = Auth::new(pool.clone(), "localhost", "https://localhost")
        .await
        .unwrap();
    assert!(auth.database().is_some());
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        usize::try_from(recorded).unwrap(),
        migrations::RUNNER_MIGRATIONS.len()
    );
    auth.close_database().await;
    let first = migrations::RUNNER_MIGRATIONS[0].version;
    sqlx::query("UPDATE _sqlx_migrations SET checksum = zeroblob(48) WHERE version = ?")
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        Auth::new(pool.clone(), "localhost", "https://localhost").await,
        Err(Error::DatabaseMigration(infraternal_db::Error::Migrate(
            infraternal_db::migrate::MigrateError::VersionMismatch(version)
        ))) if version == first
    ));
    pool.close().await;
}
