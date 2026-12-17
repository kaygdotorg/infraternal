//! Checks immutable migration metadata and compact SQL against the real SQLite engine [19,243].
use super::migrations::MIGRATIONS;
use serde_json::Value;
use sqlx::{Column, Row, SqlitePool, TypeInfo, ValueRef};

#[path = "../../build_support/compact_sql.rs"]
mod compact_sql;

async fn database() -> SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap()
}

#[test]
fn original_migration_metadata_and_checksums_are_unchanged() {
    let original = sqlx::migrate!("./migrations");
    assert_eq!(MIGRATIONS.migrations.len(), original.migrations.len());
    for (before, after) in original.iter().zip(MIGRATIONS.iter()) {
        assert_eq!(before.version, after.version);
        assert_eq!(before.description, after.description);
        assert_eq!(before.migration_type, after.migration_type);
        assert_eq!(before.checksum, after.checksum);
        assert_eq!(before.no_tx, after.no_tx);
    }
}

/// Keep quoted SQL values and identifiers intact when compacting migration text.
#[tokio::test]
async fn quoted_text_and_comment_looking_literals_keep_their_values() {
    let pool = database().await;
    for value in [
        "plain",
        "UTF-8: λ界🪟",
        "-- literal",
        "a'b",
        "a\n-- retain this line\nb",
        "a\r\n-- retain CRLF\r\nb",
        "\"[]`",
        "/* quoted */",
    ] {
        let literal = value.replace('\'', "''");
        let sql = format!(
            "-- header\n  SELECT '{literal}' AS result; -- it's a comment with \"quotes\n-- footer\n"
        );
        let actual: String = sqlx::query_scalar(sqlx::AssertSqlSafe(compact_sql::compact(&sql)))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(actual, value);
    }
    for expression in [
        "1 - - 2",
        "3 / 1",
        "length ( 'two' )",
        "coalesce ( NULL , 4 )",
    ] {
        let sql = format!("SELECT {expression}; -- trailing\n");
        let compact = compact_sql::compact(&sql);
        let original: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(compact_sql::compact(&compact), compact);
        let actual: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(compact))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(actual, original);
    }
    for name in ["name", "--name", "a\n-- quoted name\nb", "a'b"] {
        for quote in ['"', '`', '['] {
            let close = if quote == '[' { ']' } else { quote };
            let escaped = name.replace(close, &format!("{close}{close}"));
            let sql =
                format!("/* ' \"\n-- in block\n*/\n SELECT 'value' AS {quote}{escaped}{close};\n");
            let row = sqlx::query(sqlx::AssertSqlSafe(compact_sql::compact(&sql)))
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(row.columns()[0].name(), name);
            assert_eq!(row.get::<String, _>(0), "value");
        }
    }
}

/// Read a fixed schema-introspection statement for a named table or index.
async fn pragma(pool: &SqlitePool, statement: &'static str, name: &str) -> Vec<Vec<Value>> {
    sqlx::query(statement)
        .bind(name)
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|row| {
            (0..row.len())
                .map(|at| {
                    let raw = row.try_get_raw(at).unwrap();
                    if raw.is_null() {
                        Value::Null
                    } else if raw.type_info().name() == "INTEGER" {
                        Value::from(row.get::<i64, _>(at))
                    } else {
                        Value::from(row.get::<String, _>(at))
                    }
                })
                .collect()
        })
        .collect()
}

/// Compare the compact and original migrations on fresh databases, including schema metadata.
#[tokio::test]
async fn fresh_schemas_defaults_indexes_and_foreign_keys_match_original_sql() {
    let before = database().await;
    let after = database().await;
    sqlx::migrate!("./migrations").run(&before).await.unwrap();
    MIGRATIONS.run(&after).await.unwrap();
    let objects = "SELECT type,name,tbl_name FROM sqlite_master ORDER BY type,name";
    let a: Vec<(String, String, String)> =
        sqlx::query_as(objects).fetch_all(&before).await.unwrap();
    let b: Vec<(String, String, String)> = sqlx::query_as(objects).fetch_all(&after).await.unwrap();
    assert_eq!(a, b);
    for (kind, name, _) in a {
        let checks: &[&'static str] = match kind.as_str() {
            "table" => &[
                "SELECT * FROM pragma_table_xinfo(?)",
                "SELECT * FROM pragma_foreign_key_list(?)",
                "SELECT * FROM pragma_index_list(?)",
            ],
            "index" => &["SELECT * FROM pragma_index_xinfo(?)"],
            _ => &[],
        };
        for statement in checks {
            assert_eq!(
                pragma(&before, statement, &name).await,
                pragma(&after, statement, &name).await,
                "{kind} {name}"
            );
        }
    }
}

/// The squashed schema keeps nothing of the removed add-a-device-over-SSH and
/// root upgrade flows (#1140, #1141): no table of theirs, no certificate `role`, and
/// exactly the surviving triggers on hosts and certificates.
#[tokio::test]
async fn fresh_schema_has_no_tables_or_columns_of_the_removed_flows() {
    let pool = database().await;
    MIGRATIONS.run(&pool).await.unwrap();
    let removed: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE name IN ('server_ssh_key','remote_host_bootstrap',\
         'remote_bootstrap_retirement_intents','remote_host_promotions','host_activity') ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(removed, [] as [String; 0]);
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('remote_certificates') ORDER BY cid",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        columns,
        [
            "fingerprint",
            "host_id",
            "issuer_fingerprint",
            "public_key",
            "not_before",
            "not_after",
            "revoked_at",
            "execution_uid",
            "key_algorithm",
        ]
    );
    let triggers: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='trigger' \
         AND tbl_name IN ('remote_hosts','remote_certificates') ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        triggers,
        [
            "remote_certificates_key_matches_host_mode",
            "remote_certificates_key_write_once",
            "remote_certificates_role_write_once",
            "remote_hosts_mode_write_once",
            "remote_hosts_retire_mesh",
            "remote_login_cleanup_on_retirement",
        ]
    );
}

/// A host's mode and uid, and a certificate's uid, never change once written: there is
/// no exception for a move to the system service any more. Other writes to the same rows,
/// and a write that leaves the value as it is, still succeed.
#[tokio::test]
async fn host_mode_and_certificate_uid_are_write_once() {
    let pool = database().await;
    MIGRATIONS.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO users(id,owner,recovery_hash,username,display_name) VALUES('owner',1,'fixture','owner','Owner')")
        .execute(&pool)
        .await
        .unwrap();
    let host = [7_u8; 16];
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'owner','rootless',1002,1)")
        .bind(host.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?,?,zeroblob(32),zeroblob(32),100,604900,1002)")
        .bind([8_u8; 32].as_slice())
        .bind(host.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    for change in [
        "UPDATE remote_hosts SET mode='rootful',execution_uid=0 WHERE id=?",
        "UPDATE remote_hosts SET execution_uid=1003 WHERE id=?",
        "UPDATE remote_hosts SET mode='rootful' WHERE id=?",
    ] {
        let refused = sqlx::query(change)
            .bind(host.as_slice())
            .execute(&pool)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("remote host mode and uid are write-once"),
            "{change}: {refused}"
        );
    }
    let refused = sqlx::query("UPDATE remote_certificates SET execution_uid=0 WHERE host_id=?")
        .bind(host.as_slice())
        .execute(&pool)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("certificate uid is write-once"),
        "{refused}"
    );
    for unchanged in [
        "UPDATE remote_hosts SET mode=mode,execution_uid=execution_uid,hostname='worker' WHERE id=?",
        "UPDATE remote_certificates SET execution_uid=execution_uid,revoked_at=200 WHERE host_id=?",
    ] {
        let changed = sqlx::query(unchanged)
            .bind(host.as_slice())
            .execute(&pool)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(changed, 1, "{unchanged}");
    }
    let (mode, uid): (String, i64) =
        sqlx::query_as("SELECT mode,execution_uid FROM remote_hosts WHERE id=?")
            .bind(host.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((mode.as_str(), uid), ("rootless", 1002));
}
