//! Compares both D379 migration runners on private copies of one SQLite snapshot (D421).
//! The owner runs this independently of the service. Only counts leave the checker.

use infraternal_db::rusqlite::{Connection, OpenFlags, backup, types::ValueRef};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

/// Pins the clock for deterministic application rows on both work copies.
mod clock;
use std::{path::Path, process::ExitCode, time::Duration};

/// The same checksummed SQL the server and its replacement runner use.
mod migrations {
    include!(concat!(env!("OUT_DIR"), "/compact_migrations.rs"));
    include!(concat!(env!("OUT_DIR"), "/runner_migrations.rs"));
}

/// The only errors the checker may print. SQLite diagnostics can contain row values.
type Check<T> = Result<T, &'static str>;

/// Opens one file explicitly without URI interpretation or implicit file creation.
fn connect(path: &Path, flags: OpenFlags) -> Check<Connection> {
    let connection = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|_| "open")?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(|_| "busy_timeout")?;
    Ok(connection)
}

/// Takes a consistent online backup, including committed WAL pages, without running migrations.
fn snapshot(source: &Path, destination: &Path) -> Check<()> {
    std::fs::File::create_new(destination).map_err(|_| "snapshot_create")?;
    let source = connect(source, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut destination = connect(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    backup::Backup::new(&source, &mut destination)
        .and_then(|backup| backup.run_to_completion(256, Duration::from_millis(2), None))
        .map_err(|_| "snapshot")?;
    println!("snapshots=1");
    Ok(())
}

/// Open the legacy runner with the server's journal and constraint settings.
async fn sqlx_pool(path: &Path) -> Check<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5));
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|_| "old_open")
}

/// Apply the production history prelude to the private copy, before either driver migrates.
async fn normalize(path: &Path) -> Check<bool> {
    let pool = sqlx_pool(path).await?;
    let result = infraternal_server::auth::normalize_production_index(&pool)
        .await
        .map_err(|_| "history_retag");
    pool.close().await;
    result
}

/// Run the legacy migration implementation on its independent copy.
async fn migrate_sqlx(path: &Path, migrations: &sqlx::migrate::Migrator) -> Check<()> {
    let pool = sqlx_pool(path).await?;
    let result = migrations.run(&pool).await.map_err(|_| "old_migration");
    pool.close().await;
    result
}

/// Use the D379 runner with the same journal and constraint settings on its own copy.
fn migrate_rusqlite(path: &Path, migrations: &[infraternal_db::Migration]) -> Check<()> {
    let mut connection = connect(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;",
        )
        .map_err(|_| "new_pragmas")?;
    infraternal_db::migrate::run(&mut connection, migrations).map_err(|_| "new_migration")?;
    Ok(())
}

/// Counts paired rows and unequal row positions, with any unpaired row treated as unequal.
#[derive(Default)]
struct Differences {
    /// Rows read from the `SQLx` result or the original snapshot for history retention.
    old: usize,
    /// Rows read from the replacement result.
    new: usize,
    /// Row positions at which the values, storage classes or widths differ.
    unequal: usize,
}

/// Compares raw SQLite values, including embedded NULs, storage class and real bits.
fn equal(old: ValueRef<'_>, new: ValueRef<'_>) -> bool {
    match (old, new) {
        (ValueRef::Real(left), ValueRef::Real(right)) => left.to_bits() == right.to_bits(),
        _ => old == new,
    }
}

/// Walks deterministic query results without holding a table of data in process memory.
fn compare_rows(
    old: &Connection,
    old_sql: &str,
    new: &Connection,
    new_sql: &str,
) -> infraternal_db::rusqlite::Result<Differences> {
    let mut old_statement = old.prepare(old_sql)?;
    let mut new_statement = new.prepare(new_sql)?;
    let old_width = old_statement.column_count();
    let new_width = new_statement.column_count();
    let mut old_rows = old_statement.query([])?;
    let mut new_rows = new_statement.query([])?;
    let mut diff = Differences::default();
    loop {
        let left = old_rows.next()?;
        let right = new_rows.next()?;
        diff.old += usize::from(left.is_some());
        diff.new += usize::from(right.is_some());
        match (left, right) {
            (None, None) => return Ok(diff),
            (Some(left), Some(right)) if old_width == new_width => {
                for index in 0..old_width {
                    if !equal(left.get_ref(index)?, right.get_ref(index)?) {
                        diff.unequal += 1;
                        break;
                    }
                }
            }
            _ => diff.unequal += 1,
        }
    }
}

/// Quotes a schema identifier without treating its text as part of the query.
fn identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Selects all visible and generated columns, ordered by real rowid or declared primary key.
fn table_query(
    connection: &Connection,
    table: &str,
    without_rowid: bool,
) -> infraternal_db::rusqlite::Result<String> {
    let mut statement =
        connection.prepare("SELECT name, pk FROM pragma_table_xinfo(?) ORDER BY cid")?;
    let columns: Vec<(String, i64)> = statement
        .query_map([table], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let name = identifier(table);
    let select = columns
        .iter()
        .map(|(name, _)| identifier(name))
        .collect::<Vec<_>>()
        .join(",");
    if without_rowid {
        let mut keys: Vec<_> = columns.iter().filter(|(_, key)| *key > 0).collect();
        keys.sort_unstable_by_key(|(_, key)| *key);
        let order = keys
            .iter()
            .map(|(key, _)| identifier(key))
            .collect::<Vec<_>>()
            .join(",");
        Ok(format!("SELECT {select} FROM {name} ORDER BY {order}"))
    } else {
        let rowid = ["rowid", "_rowid_", "oid"]
            .into_iter()
            .find(|alias| {
                columns
                    .iter()
                    .all(|(name, _)| !name.eq_ignore_ascii_case(alias))
            })
            .ok_or(infraternal_db::rusqlite::Error::InvalidQuery)?;
        Ok(format!(
            "SELECT {rowid},{select} FROM {name} ORDER BY {rowid}"
        ))
    }
}

/// Counts persisted tables and rows. Includes shadow tables and SQLite counters when present.
fn compare_tables(old: &Connection, new: &Connection) -> Check<(usize, Differences)> {
    let mut statement = old
        .prepare("SELECT name, wr FROM pragma_table_list WHERE schema='main' AND type!='view' AND name NOT IN ('sqlite_schema','_sqlx_migrations') ORDER BY name")
        .map_err(|_| "table_list")?;
    let tables = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
        })
        .map_err(|_| "table_list")?;
    let mut counts = Differences::default();
    let mut checked = 0;
    for table in tables {
        let (table, without_rowid) = table.map_err(|_| "table_list")?;
        let sql = table_query(old, &table, without_rowid).map_err(|_| "table_order")?;
        let diff = compare_rows(old, &sql, new, &sql).map_err(|_| "table_read")?;
        counts.old += diff.old;
        counts.new += diff.new;
        counts.unequal += diff.unequal;
        checked += 1;
    }
    Ok((checked, counts))
}

/// Compares every history identity and requires valid success flags in both copies.
fn compare_history(
    snapshot: &Connection,
    old: &Connection,
    new: &Connection,
    retagged: bool,
) -> Check<usize> {
    const STABLE: &str =
        "SELECT version,description,success,checksum FROM _sqlx_migrations ORDER BY version";
    const COMPLETE: &str = "SELECT version,description,installed_on,success,checksum,execution_time FROM _sqlx_migrations";
    let stable = compare_rows(old, STABLE, new, STABLE).map_err(|_| "history_compare")?;
    let invalid_old = invalid_migration_success(old)?;
    let invalid_new = invalid_migration_success(new)?;
    let has_history: bool = snapshot.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='_sqlx_migrations')",
        [], |row| row.get(0)
    ).map_err(|_| "history_source")?;
    let (original, carried_differences) = if has_history {
        compare_original_history(snapshot, old, new, COMPLETE, retagged)?
    } else {
        (0, 0)
    };
    let unequal = stable.unequal + carried_differences;
    println!(
        "history_original={original} history_old={} history_new={} history_retagged={} history_differences={unequal} history_invalid_old={invalid_old} history_invalid_new={invalid_new}",
        stable.old,
        stable.new,
        usize::from(retagged)
    );
    Ok(unequal + invalid_old + invalid_new)
}

/// Count flags that cannot represent a successful migration, even when the two copies agree.
fn invalid_migration_success(connection: &Connection) -> Check<usize> {
    let count: i64 = connection
        .query_row(
            "SELECT count(*) FROM _sqlx_migrations WHERE typeof(success) != 'integer' OR success != 1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "history_success")?;
    usize::try_from(count).map_err(|_| "history_success")
}

/// The original rows must retain every value except the exact historical version retag.
fn compare_original_history(
    snapshot: &Connection,
    old: &Connection,
    new: &Connection,
    complete: &str,
    retagged: bool,
) -> Check<(usize, usize)> {
    let version = if retagged {
        "CASE WHEN version=20 THEN 22 ELSE version END"
    } else {
        "version"
    };
    let mut statement = snapshot
        .prepare(&format!("SELECT {version} FROM _sqlx_migrations"))
        .map_err(|_| "history_source")?;
    let versions = statement
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(|_| "history_source")?
        .map(|version| version.map(|value| value.to_string()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "history_source")?;
    let originals = format!(
        "SELECT {version} AS carried_version,description,installed_on,success,checksum,execution_time FROM _sqlx_migrations ORDER BY carried_version"
    );
    let carried = format!(
        "{complete} WHERE version IN ({}) ORDER BY version",
        versions.join(",")
    );
    let old_carried =
        compare_rows(snapshot, &originals, old, &carried).map_err(|_| "history_compare")?;
    let new_carried =
        compare_rows(snapshot, &originals, new, &carried).map_err(|_| "history_compare")?;
    Ok((versions.len(), old_carried.unequal + new_carried.unequal))
}

/// Counts integrity failures without exposing SQLite's diagnostic strings or data.
fn integrity(connection: &Connection) -> Check<i64> {
    connection
        .query_row(
            "SELECT count(*) FROM pragma_integrity_check WHERE integrity_check != 'ok'",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "integrity_check")
}

/// Counts persisted metadata differences and requires both migrated copies to be in WAL mode.
fn metadata_differences(old: &Connection, new: &Connection) -> Check<usize> {
    let pragma = "SELECT user_version,application_id,encoding FROM pragma_user_version,pragma_application_id,pragma_encoding";
    let header = compare_rows(old, pragma, new, pragma).map_err(|_| "metadata_read")?;
    let journal_mode = |connection: &Connection| -> Check<String> {
        connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|_| "metadata_read")
    };
    let old_mode = journal_mode(old)?;
    let new_mode = journal_mode(new)?;
    Ok(header.unequal + usize::from(old_mode != "wal" || new_mode != old_mode))
}

/// Prepares both inputs from one closed snapshot and compares schema, contents and history.
async fn compare(folder: &Path) -> Check<()> {
    let snapshot_file = folder.join("snapshot.sqlite");
    let old_file = folder.join("old.sqlite");
    let new_file = folder.join("new.sqlite");
    for path in [&old_file, &new_file] {
        std::fs::File::create_new(path).map_err(|_| "copy_create")?;
        std::fs::copy(&snapshot_file, path).map_err(|_| "copy")?;
    }
    let (old_retag, new_retag) = tokio::join!(normalize(&old_file), normalize(&new_file));
    let retagged = old_retag?;
    if retagged != new_retag? {
        return Err("retag_difference");
    }
    let migrations = clock::ClockedMigrations::new()?;
    let replacement_path = new_file.clone();
    let replacement =
        tokio::task::spawn_blocking(move || migrate_rusqlite(&replacement_path, &migrations.new));
    let (old_result, new_result) =
        tokio::join!(migrate_sqlx(&old_file, &migrations.old), replacement);
    old_result?;
    new_result.map_err(|_| "new_worker")??;

    let snapshot = connect(&snapshot_file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let old = connect(&old_file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let new = connect(&new_file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let old_integrity = integrity(&old)?;
    let new_integrity = integrity(&new)?;
    println!("integrity_old={old_integrity} integrity_new={new_integrity}");
    let schema_sql = "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name";
    let schema = compare_rows(&old, schema_sql, &new, schema_sql).map_err(|_| "schema_read")?;
    println!(
        "schema_old={} schema_new={} schema_differences={}",
        schema.old, schema.new, schema.unequal
    );
    if schema.unequal != 0 {
        return Err("schema_difference");
    }
    let (tables, rows) = compare_tables(&old, &new)?;
    println!(
        "tables={tables} rows_old={} rows_new={} row_differences={}",
        rows.old, rows.new, rows.unequal
    );
    let metadata = metadata_differences(&old, &new)?;
    println!("metadata_differences={metadata}");
    let history = compare_history(&snapshot, &old, &new, retagged)?;
    if old_integrity != 0
        || new_integrity != 0
        || rows.unequal != 0
        || metadata != 0
        || history != 0
    {
        return Err("difference");
    }
    Ok(())
}

/// Dispatches one private backup or comparison and reports only a fixed phase on failure.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("errors=1 phase=panic")));
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [mode, source, destination] if mode == "snapshot" => {
            snapshot(Path::new(source), Path::new(destination))
        }
        [mode, folder] if mode == "compare" => compare(Path::new(folder)).await,
        _ => Err("arguments"),
    };
    if let Err(phase) = result {
        eprintln!("errors=1 phase={phase}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Synthetic comparisons exercise the same row cursor used on the owner's snapshot.
#[cfg(test)]
mod tests {
    use super::*;

    /// Matching malformed history cannot count as successful on either copy.
    #[test]
    fn rejects_matching_noncanonical_migration_success() -> Check<()> {
        let snapshot = Connection::open_in_memory().map_err(|_| "fixture")?;
        let old = Connection::open_in_memory().map_err(|_| "fixture")?;
        let new = Connection::open_in_memory().map_err(|_| "fixture")?;
        for connection in [&snapshot, &old, &new] {
            connection
                .execute_batch(
                    "CREATE TABLE _sqlx_migrations(version,description,installed_on,success,checksum,execution_time);
                     INSERT INTO _sqlx_migrations VALUES(1,'fixture','fixture',2,x'01',0);",
                )
                .map_err(|_| "fixture")?;
        }
        assert_ne!(compare_history(&snapshot, &old, &new, false)?, 0);
        for connection in [&snapshot, &old, &new] {
            connection
                .execute_batch("UPDATE _sqlx_migrations SET success='1';")
                .map_err(|_| "fixture")?;
        }
        assert_ne!(compare_history(&snapshot, &old, &new, false)?, 0);
        Ok(())
    }

    /// The metadata comparison notices rollback mode and requires WAL on both copies.
    #[test]
    fn rejects_journal_mode_difference_and_matching_rollback_mode() -> Check<()> {
        let folder =
            infraternal_test_support::SocketTempDir::new("old.sqlite").map_err(|_| "fixture")?;
        let old = Connection::open(folder.join("old.sqlite")).map_err(|_| "fixture")?;
        let new = Connection::open(folder.join("new.sqlite")).map_err(|_| "fixture")?;
        old.execute_batch("PRAGMA journal_mode=WAL;")
            .map_err(|_| "fixture")?;
        assert_ne!(metadata_differences(&old, &new)?, 0);
        new.execute_batch("PRAGMA journal_mode=WAL;")
            .map_err(|_| "fixture")?;
        assert_eq!(metadata_differences(&old, &new)?, 0);
        for connection in [&old, &new] {
            connection
                .execute_batch("PRAGMA journal_mode=DELETE;")
                .map_err(|_| "fixture")?;
        }
        assert_ne!(metadata_differences(&old, &new)?, 0);
        Ok(())
    }

    /// Both runners may initialize a snapshot that has no migration history.
    #[tokio::test]
    async fn compares_a_fresh_snapshot_with_no_history() -> Check<()> {
        let folder = infraternal_test_support::SocketTempDir::new("snapshot.sqlite")
            .map_err(|_| "fixture")?;
        let source = Connection::open(folder.join("snapshot.sqlite")).map_err(|_| "fixture")?;
        source
            .execute_batch("PRAGMA user_version=43; PRAGMA application_id=42;")
            .map_err(|_| "fixture")?;
        drop(source);
        compare(folder.path()).await
    }

    /// The previously shipped index keeps its complete history while it is moved to version 22.
    #[tokio::test]
    async fn compares_the_legacy_retag_and_clocked_pending_migrations() -> Check<()> {
        let folder = infraternal_test_support::SocketTempDir::new("snapshot.sqlite")
            .map_err(|_| "fixture")?;
        let path = folder.join("snapshot.sqlite");
        std::fs::File::create_new(&path).map_err(|_| "fixture")?;
        let pool = sqlx_pool(&path).await?;
        let mut older: Vec<_> = migrations::MIGRATIONS
            .migrations
            .iter()
            .filter(|migration| migration.version < 20)
            .cloned()
            .collect();
        let mut shipped = migrations::MIGRATIONS
            .iter()
            .find(|migration| migration.version == 22)
            .ok_or("fixture_migration")?
            .clone();
        shipped.version = 20;
        older.push(shipped);
        sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(older),
            ..sqlx::migrate::Migrator::DEFAULT
        }
        .run(&pool)
        .await
        .map_err(|_| "fixture_migration")?;
        sqlx::query("INSERT INTO users(id,name,username,display_name,owner,recovery_hash) VALUES('history-user','history','history','History',1,'synthetic-hash')")
            .execute(&pool).await.map_err(|_| "fixture_seed")?;
        pool.close().await;
        compare(folder.path()).await
    }

    /// Existing API keys get equal public IDs from both runners, so a real snapshot with keys
    /// compares clean. Without the random-source pin in `clock` each key differs (#580, #798).
    #[tokio::test]
    async fn compares_api_keys_backfilled_by_the_ended_keys_migration() -> Check<()> {
        let folder = infraternal_test_support::SocketTempDir::new("snapshot.sqlite")
            .map_err(|_| "fixture")?;
        let path = folder.join("snapshot.sqlite");
        std::fs::File::create_new(&path).map_err(|_| "fixture")?;
        let pool = sqlx_pool(&path).await?;
        sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(
                migrations::MIGRATIONS
                    .migrations
                    .iter()
                    .filter(|migration| migration.version < 20_261_205_075_758)
                    .cloned()
                    .collect(),
            ),
            ..sqlx::migrate::Migrator::DEFAULT
        }
        .run(&pool)
        .await
        .map_err(|_| "fixture_migration")?;
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "fixture")?
                .as_secs(),
        )
        .map_err(|_| "fixture")?;
        sqlx::query("INSERT INTO users(id,name,username,display_name,owner,recovery_hash) VALUES('key-user','keys','keys','Keys',1,'synthetic-hash')")
            .execute(&pool).await.map_err(|_| "fixture_seed")?;
        // One live key stays in api_keys; one recently revoked key moves to the ended table.
        for (hash, expires_at, dead) in [("live-key", now + 86_400, 0), ("ended-key", now - 60, 1)]
        {
            sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,'key-user','fixture','[]',?,?,?)")
                .bind(hash).bind(now).bind(expires_at).bind(dead)
                .execute(&pool).await.map_err(|_| "fixture_seed")?;
        }
        pool.close().await;
        compare(folder.path()).await
    }

    /// A NUL-bearing text mismatch and a storage-class mismatch are both visible.
    #[test]
    fn compares_raw_values_and_counts_unpaired_rows() -> infraternal_db::rusqlite::Result<()> {
        let old = Connection::open_in_memory()?;
        let new = Connection::open_in_memory()?;
        old.execute_batch(
            "CREATE TABLE rows(x); INSERT INTO rows VALUES (char(65,0,66)),(1),(x'01');",
        )?;
        new.execute_batch("CREATE TABLE rows(x); INSERT INTO rows VALUES (char(65,0,67)),(1.0);")?;
        let sql = "SELECT x FROM rows ORDER BY rowid";
        let result = compare_rows(&old, sql, &new, sql)?;
        assert_eq!((result.old, result.new, result.unequal), (3, 2, 3));
        Ok(())
    }

    /// A rowid difference matters on ordinary tables even when visible cells match.
    #[test]
    fn checks_storage_keys_and_uses_composite_primary_keys() -> Check<()> {
        let old = Connection::open_in_memory().map_err(|_| "fixture")?;
        let new = Connection::open_in_memory().map_err(|_| "fixture")?;
        for connection in [&old, &new] {
            connection
                .execute_batch(
                    "CREATE TABLE rows(x);
                 CREATE TABLE keys(a,b,PRIMARY KEY(b,a)) WITHOUT ROWID;
                 INSERT INTO keys VALUES (3,4),(5,6);",
                )
                .map_err(|_| "fixture")?;
        }
        old.execute_batch("INSERT INTO rows(rowid,x) VALUES(1,0)")
            .map_err(|_| "fixture")?;
        new.execute_batch("INSERT INTO rows(rowid,x) VALUES(2,0)")
            .map_err(|_| "fixture")?;
        let (tables, rows) = compare_tables(&old, &new)?;
        assert_eq!((tables, rows.old, rows.new, rows.unequal), (2, 3, 3, 1));
        Ok(())
    }
}
