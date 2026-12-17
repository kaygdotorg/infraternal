//! Prove timestamped migrations after the schema file keep strict `SQLx` validation [D347, #344].
use super::migrations::MIGRATIONS;
use sqlx::{
    SqlitePool,
    migrate::{MigrateError, Migrator},
};
use std::borrow::Cow;

/// Earlier and later independent branch versions, both after the schema file.
const EARLIER: i64 = 20_261_104_153_000;
/// A branch may reach a database before another branch with an earlier timestamp.
const LATER: i64 = 20_261_104_160_000;

/// The shipping migrations followed by the two fixture branches, with the shipping
/// migrator's validation flags.
fn with_branches() -> Migrator {
    let fixtures = sqlx::migrate!("./tests/fixtures/migration-timestamps");
    let mut migrations = MIGRATIONS.iter().cloned().collect::<Vec<_>>();
    migrations.extend(fixtures.iter().cloned());
    migrations.sort_by_key(|m| m.version);
    Migrator {
        migrations: Cow::Owned(migrations),
        ignore_missing: MIGRATIONS.ignore_missing,
        locking: MIGRATIONS.locking,
        no_tx: MIGRATIONS.no_tx,
        table_name: MIGRATIONS.table_name.clone(),
        create_schemas: MIGRATIONS.create_schemas.clone(),
    }
}

/// Use one real SQLite connection so the in-memory history survives each startup.
async fn database() -> SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap()
}

/// Read the complete stored checksums in numeric order.
async fn checksums(pool: &SqlitePool) -> Vec<(i64, Vec<u8>)> {
    sqlx::query_as("SELECT version,checksum FROM _sqlx_migrations ORDER BY version")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
/// Every shipping migration sorts before the fixture branches, so a fresh database runs the
/// schema file first and then the branches in timestamp order.
async fn timestamps_run_after_the_schema_file_in_order() {
    let merged = with_branches();
    let shipping = MIGRATIONS.iter().map(|m| m.version).collect::<Vec<_>>();
    assert!(shipping.iter().all(|version| *version < EARLIER));
    assert_eq!(
        merged.iter().map(|m| m.version).collect::<Vec<_>>(),
        [shipping, vec![EARLIER, LATER]].concat()
    );
    let pool = database().await;
    merged.run(&pool).await.unwrap();
    let events: Vec<String> =
        sqlx::query_scalar("SELECT name FROM timestamp_events ORDER BY rowid")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(events, ["earlier", "later"]);
}

#[tokio::test]
/// A merged earlier timestamp runs after a later one without ignoring missing files or altered SQL.
async fn timestamp_out_of_order_keeps_missing_and_checksum_checks() {
    let pool = database().await;
    let mut later_branch = with_branches();
    later_branch
        .migrations
        .to_mut()
        .retain(|m| m.version != EARLIER);
    later_branch.run(&pool).await.unwrap();
    let before = checksums(&pool).await;
    let merged = with_branches();
    assert!(!merged.ignore_missing);
    merged.run(&pool).await.unwrap();
    let after = checksums(&pool).await;
    for row in &before {
        assert!(after.contains(row));
    }
    merged.run(&pool).await.unwrap();
    let events: Vec<String> =
        sqlx::query_scalar("SELECT name FROM timestamp_events ORDER BY rowid")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(events, ["later", "earlier"]);
    // Running the old branch again is a downgrade with an absent applied file, not out-of-order apply.
    assert!(matches!(
        later_branch.run(&pool).await,
        Err(MigrateError::VersionMissing(EARLIER))
    ));
    let first = MIGRATIONS.iter().next().unwrap().version;
    for version in [first, EARLIER, LATER] {
        let original = checksums(&pool).await;
        sqlx::query("UPDATE _sqlx_migrations SET checksum=x'00' WHERE version=?")
            .bind(version)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            matches!(merged.run(&pool).await, Err(MigrateError::VersionMismatch(found)) if found == version)
        );
        let checksum = &original.iter().find(|row| row.0 == version).unwrap().1;
        sqlx::query("UPDATE _sqlx_migrations SET checksum=? WHERE version=?")
            .bind(checksum)
            .bind(version)
            .execute(&pool)
            .await
            .unwrap();
    }
}
