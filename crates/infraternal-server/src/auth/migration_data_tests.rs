//! Checks immutable migration metadata and compact SQL against the real SQLite engine [19,243].
use super::migration_compat::MIGRATIONS;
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
