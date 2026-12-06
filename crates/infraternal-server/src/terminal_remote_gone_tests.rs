//! A permission nobody used leaves an open row that expires once its host's census
//! does not list it; a listed or a young row, and another host's, are untouched
//! (#580, J1668).
use super::*;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use uuid::Uuid;

/// A migrated in-memory database with a person and two machines.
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

/// Add an open row of `host` created at `created`.
async fn row(pool: &SqlitePool, host: Uuid, created: i64) -> [u8; 16] {
    let id = *Uuid::new_v4().as_bytes();
    sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,remote_host_id) VALUES (?,'p',?,?,?)")
        .bind(id.as_slice())
        .bind(created)
        .bind(created)
        .bind(host.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    id
}

/// Whether the row is still open.
async fn open(pool: &SqlitePool, id: [u8; 16]) -> bool {
    sqlx::query_scalar("SELECT closed_at IS NULL FROM terminal_sessions WHERE id=?")
        .bind(id.as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Only an old, unlisted row of the reporting host closes.
#[tokio::test]
async fn only_an_old_unreported_row_of_the_reporting_host_expires() {
    let (pool, host, other) = world().await;
    let now = 100_000;
    let old = now - RESERVATION_GRACE_SECONDS - 1;
    let (abandoned, listed, young, elsewhere) = (
        row(&pool, host, old).await,
        row(&pool, host, old).await,
        row(&pool, host, now - 10).await,
        row(&pool, other, old).await,
    );
    assert_eq!(
        expire_unreported(&pool, host, &[listed], now)
            .await
            .unwrap()
            .closed,
        1
    );
    assert!(!open(&pool, abandoned).await);
    for kept in [listed, young, elsewhere] {
        assert!(open(&pool, kept).await);
    }
    assert_eq!(
        expire_unreported(&pool, host, &[listed], now)
            .await
            .unwrap()
            .closed,
        0
    );
}

/// Live old rows never use up the batch: an abandoned row newer than a full
/// page of live ones still closes in the same pass.
#[tokio::test]
async fn live_old_rows_do_not_hide_newer_abandoned_ones() {
    let (pool, host, _) = world().await;
    let now = 100_000;
    let old = now - RESERVATION_GRACE_SECONDS - 100;
    let mut live = Vec::new();
    for _ in 0..(usize::try_from(EXPIRE_BATCH).unwrap() + 20) {
        live.push(row(&pool, host, old).await);
    }
    let abandoned = row(&pool, host, old + 50).await;
    let expiry = expire_unreported(&pool, host, &live, now).await.unwrap();
    assert_eq!(expiry.closed, 1);
    assert!(!open(&pool, abandoned).await);
    assert!(open(&pool, live[0]).await);
}

/// A row still inside its grace arms a deadline for a quiet host: the pass says
/// when to look again, and that pass then closes the row.
#[tokio::test]
async fn a_young_unreported_row_arms_the_next_check() {
    let (pool, host, _) = world().await;
    let now = 100_000;
    let young = row(&pool, host, now - 10).await;
    let first = expire_unreported(&pool, host, &[], now).await.unwrap();
    assert_eq!(first.closed, 0);
    let at = first.next.expect("a deadline");
    assert_eq!(at, now - 10 + RESERVATION_GRACE_SECONDS + 1);
    let second = expire_unreported(&pool, host, &[], at).await.unwrap();
    assert_eq!(second.closed, 1);
    assert!(!open(&pool, young).await);
    assert_eq!(second.next, None);
}

/// A recorded reservation wakes a sleeping observer, even if it was recorded
/// between the observer's pass and its wait: the wait future exists before the
/// pass ends, so the wake is not lost.
#[tokio::test]
async fn a_new_reservation_wakes_a_waiting_observer() {
    let waiting = reservation_recorded();
    reserved();
    tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
        .await
        .expect("woken by the reservation");
}

/// The observer makes its wake future before it scans, as `observe` does: a
/// reservation recorded while the scan is still running is not lost, so the wait
/// that follows the scan resolves at once (J1785 P2).
#[tokio::test]
async fn a_reservation_recorded_during_the_scan_still_wakes_the_wait() {
    let (pool, host, _other) = world().await;
    let waiting = reservation_recorded();
    let scan = async {
        // The record lands while the scan is in flight.
        reserved();
        expire_unreported(&pool, host, &[], 1_000).await.unwrap()
    };
    let _ = scan.await;
    tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
        .await
        .expect("a reservation made during the scan wakes the next wait");
}
