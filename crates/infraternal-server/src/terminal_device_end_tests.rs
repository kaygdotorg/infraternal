//! A device's session-ended report closes only its own open row, names the
//! account to notify only for an ordinary end, and still notifies after the
//! census closed the row first (#893, #770).
use super::*;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use uuid::Uuid;

/// A migrated in-memory database with a person and two devices.
async fn world() -> (SqlitePool, Uuid, Uuid) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            "sqlite::memory:"
                .parse::<SqliteConnectOptions>()
                .unwrap()
                .foreign_keys(true),
        )
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO users(id,name,username,owner,recovery_hash) VALUES ('p','p','p',1,'t')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    for host in [a, b] {
        sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES (?,'p','rootful',0,unixepoch())")
            .bind(host.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    (pool, a, b)
}

/// Add an open row of `host` (or of the server itself for `None`).
async fn row(pool: &SqlitePool, host: Option<Uuid>) -> [u8; 16] {
    let id = *Uuid::new_v4().as_bytes();
    sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,remote_host_id) VALUES (?,'p',1,1,?)")
        .bind(id.as_slice())
        .bind(host.map(|host| host.as_bytes().to_vec()))
        .execute(pool)
        .await
        .unwrap();
    id
}

/// The row's `closed_at`, `None` while open.
async fn closed_at(pool: &SqlitePool, id: [u8; 16]) -> Option<i64> {
    sqlx::query_scalar("SELECT closed_at FROM terminal_sessions WHERE id=?")
        .bind(id.as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An ordinary end closes the reporting device's open row and names its
/// account; a retired end closes it and names nobody.
#[tokio::test]
async fn an_ordinary_end_closes_the_row_and_names_the_account() {
    let (pool, host, _) = world().await;
    let now = 100_000;
    let (ended, retired) = (row(&pool, Some(host)).await, row(&pool, Some(host)).await);
    let recorded = record(
        &pool,
        Some(host),
        SessionEnd {
            id: ended,
            retired: false,
        },
        now,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        recorded,
        Recorded {
            closed: true,
            finished_for: Some("p".into())
        }
    );
    assert_eq!(closed_at(&pool, ended).await, Some(now));
    let recorded = record(
        &pool,
        Some(host),
        SessionEnd {
            id: retired,
            retired: true,
        },
        now,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        recorded,
        Recorded {
            closed: true,
            finished_for: None
        }
    );
    assert_eq!(closed_at(&pool, retired).await, Some(now));
}

/// Another device's row, the server's own row and an unknown id are left alone.
#[tokio::test]
async fn a_report_never_touches_another_devices_row() {
    let (pool, host, other) = world().await;
    let now = 100_000;
    let (elsewhere, local) = (row(&pool, Some(other)).await, row(&pool, None).await);
    for id in [elsewhere, local, *Uuid::new_v4().as_bytes()] {
        let recorded = record(
            &pool,
            Some(host),
            SessionEnd { id, retired: false },
            now,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            recorded,
            Recorded {
                closed: false,
                finished_for: None
            }
        );
    }
    assert_eq!(closed_at(&pool, elsewhere).await, None);
    assert_eq!(closed_at(&pool, local).await, None);
    // The server's own embedded link reports its own rows with no host.
    let recorded = record(
        &pool,
        None,
        SessionEnd {
            id: local,
            retired: false,
        },
        now,
        false,
    )
    .await
    .unwrap();
    assert!(recorded.closed);
    assert_eq!(recorded.finished_for.as_deref(), Some("p"));
}

/// The census closes the row first; the report that follows still names the
/// account while the close is recent, keeps the first `closed_at`, and a late
/// report names nobody.
#[tokio::test]
async fn a_report_after_the_census_close_still_notifies_only_while_recent() {
    let (pool, host, _) = world().await;
    let now = 100_000;
    let id = row(&pool, Some(host)).await;
    sqlx::query("UPDATE terminal_sessions SET closed_at=? WHERE id=?")
        .bind(now - 1)
        .bind(id.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let end = SessionEnd { id, retired: false };
    let recorded = record(&pool, Some(host), end, now, false).await.unwrap();
    assert_eq!(
        recorded,
        Recorded {
            closed: false,
            finished_for: Some("p".into())
        }
    );
    assert_eq!(closed_at(&pool, id).await, Some(now - 1));
    let late = now - 1 + REPORT_WINDOW_SECONDS + 1;
    let recorded = record(&pool, Some(host), end, late, false).await.unwrap();
    assert_eq!(recorded.finished_for, None);
}

/// During an update switch the row stays open for the census to close later,
/// and the account is still named.
#[tokio::test]
async fn a_frozen_switch_skips_the_row_write_but_still_notifies() {
    let (pool, host, _) = world().await;
    let id = row(&pool, Some(host)).await;
    let end = SessionEnd { id, retired: false };
    let recorded = record(&pool, Some(host), end, 100_000, true).await.unwrap();
    assert!(!recorded.closed);
    assert_eq!(recorded.finished_for.as_deref(), Some("p"));
    assert_eq!(closed_at(&pool, id).await, None);
}
