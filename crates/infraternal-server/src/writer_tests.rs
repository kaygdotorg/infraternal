//! Socket resume refusals and the D379 writer's terminal row rules: session records and census
//! closes. The per-device input writer tests went with the server terminal relay (#893, D422,
//! D491).
use super::*;

#[path = "websocket_authority_tests.rs"]
mod authority_watchdog;

#[path = "websocket_busy_edge_tests.rs"]
pub(super) mod busy_edges;

async fn database() -> (SqlitePool, String, [u8; 16]) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    Auth::new(
        pool.clone(),
        "auth.example.test",
        "https://auth.example.test",
    )
    .await
    .unwrap();
    let user = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,username,display_name,owner,recovery_hash) VALUES (?,'writer','writer','Writer',1,'unused-test-hash')")
        .bind(&user).execute(&pool).await.unwrap();
    let session = [7; 16];
    sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,input_acked_u64) VALUES (?,?,0,0,?)")
        .bind(session.as_slice()).bind(&user).bind(77_u64.to_be_bytes().as_slice()).execute(&pool).await.unwrap();
    (pool, user, session)
}

#[tokio::test]
async fn resume_refusals_distinguish_connection_state_and_lost_token_rotation() {
    let (pool, user, _) = database().await;
    let welcome = new_connection(&pool, &user, 0, None, None).await.unwrap();
    let id = welcome.connection_id;
    let token = welcome.resume_token;
    let refused = resume_connection(&pool, &user, id, token, 0, None, None)
        .await
        .err()
        .unwrap();
    assert!(matches!(refused, sqlx::Error::Protocol(ref check) if check == "connection_active"));
    sqlx::query("UPDATE websocket_connections SET active=0,expires_at=120")
        .execute(&pool)
        .await
        .unwrap();
    for (owner, requested_id, requested_token, now, expected) in [
        ("another-person", id, token, 0, "connection_owner"),
        (user.as_str(), [9; 16], token, 0, "connection_missing"),
        (user.as_str(), id, token, 121, "resume_expired"),
        (user.as_str(), id, [0; 32], 0, "token_mismatch"),
    ] {
        let refused =
            resume_connection(&pool, owner, requested_id, requested_token, now, None, None)
                .await
                .err()
                .unwrap();
        assert!(matches!(refused, sqlx::Error::Protocol(ref check) if check == expected));
    }
    // Rotation committed but the transport lost Welcome: the browser still has
    // its old token. Diagnose the mismatch without weakening token validation.
    resume_connection(&pool, &user, id, token, 0, None, None)
        .await
        .unwrap();
    sqlx::query("UPDATE websocket_connections SET active=0,expires_at=120")
        .execute(&pool)
        .await
        .unwrap();
    let refused = resume_connection(&pool, &user, id, token, 0, None, None)
        .await
        .err()
        .unwrap();
    assert!(matches!(refused, sqlx::Error::Protocol(ref check) if check == "token_mismatch"));
}

/// A WAL database file under a fresh private directory, shaped like the server's
/// own, so `Auth` puts its D379 writer in front of it (#562).
async fn disk_database() -> (SqlitePool, String, [u8; 16], Auth, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("infraternal-claim-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("infraternal.sqlite"))
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .synchronous(sqlx::sqlite::SqliteSynchronous::Normal),
        )
        .await
        .unwrap();
    let auth = Auth::new(
        pool.clone(),
        "auth.example.test",
        "https://auth.example.test",
    )
    .await
    .unwrap();
    assert!(
        auth.database().is_some(),
        "an on-disk Auth owns a D379 pool"
    );
    let user = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,username,display_name,owner,recovery_hash) VALUES (?,'writer','writer','Writer',1,'unused-test-hash')")
        .bind(&user).execute(&pool).await.unwrap();
    let session = [7; 16];
    sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,input_acked_u64) VALUES (?,?,0,0,?)")
        .bind(session.as_slice()).bind(&user).bind(77_u64.to_be_bytes().as_slice()).execute(&pool).await.unwrap();
    (pool, user, session, auth, dir)
}

/// Opening a terminal records its session row on the D379 writer under the
/// sqlx statement's rules: only for a live login session, never twice for one
/// id, never for a host the account does not own.
#[tokio::test]
async fn opened_session_row_is_recorded_on_the_d379_writer_under_the_sqlx_rules() {
    let (pool, user, _session, auth, dir) = disk_database().await;
    let now = unix_seconds().unwrap();
    let hash = crate::auth::hash("open-token");
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,?,'open',?,?,1)")
        .bind(&hash).bind(&user).bind(now + 3600).bind(now)
        .execute(&pool).await.unwrap();
    // The record takes the sign-in's hash; these are the two sign-ins this test uses.
    let other = crate::auth::hash("other-token");
    let new = |id: u8, token: &'static str, host: Option<Vec<u8>>| {
        crate::terminal_session_record::NewSession {
            session_id: [id; 16],
            user_id: &user,
            host,
            session_token_hash: if token == "open-token" { &hash } else { &other },
            now,
        }
    };
    assert!(crate::terminal_session_record::record(&auth, &pool, new(1, "open-token", None)).await);
    let row: (i64, i64) =
        sqlx::query_as("SELECT created_at,last_seen FROM terminal_sessions WHERE id=?")
            .bind([1_u8; 16].as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, (now, now));
    assert!(
        !crate::terminal_session_record::record(&auth, &pool, new(1, "open-token", None)).await,
        "a duplicate id is refused"
    );
    assert!(
        !crate::terminal_session_record::record(&auth, &pool, new(2, "other-token", None)).await,
        "no live login session"
    );
    assert!(
        !crate::terminal_session_record::record(
            &auth,
            &pool,
            new(3, "open-token", Some(vec![9; 16]))
        )
        .await,
        "unknown remote host"
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM terminal_sessions WHERE id IN (?,?)")
        .bind([2_u8; 16].as_slice())
        .bind([3_u8; 16].as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0, "refused opens leave no row");
    let _ = std::fs::remove_dir_all(dir);
}

/// Add a terminal row to the on-disk fixture: `closed_at` set or not, local
/// or on the remote host `host`.
async fn census_row(
    pool: &SqlitePool,
    user: &str,
    id: u8,
    closed_at: Option<i64>,
    host: Option<&[u8]>,
) {
    sqlx::query("INSERT INTO terminal_sessions(id,user_id,created_at,last_seen,closed_at,remote_host_id) VALUES (?,?,1,1,?,?)")
        .bind([id; 16].as_slice()).bind(user).bind(closed_at).bind(host)
        .execute(pool).await.unwrap();
}

/// Each row's `closed_at`, by id byte, for the census tests.
async fn closed_at(pool: &SqlitePool, id: u8) -> Option<i64> {
    sqlx::query_scalar("SELECT closed_at FROM terminal_sessions WHERE id=?")
        .bind([id; 16].as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A census close on the D379 writer keeps the sqlx rules: an open local row
/// the census does not list closes; a listed row stays open; an earlier
/// closure time is kept; a remote host's row is never touched; and a census
/// that is not available closes nothing (#562).
#[tokio::test]
async fn census_close_on_the_d379_writer_keeps_the_sqlx_rules() {
    let (pool, user, gone, auth, dir) = disk_database().await;
    let host = [9_u8; 16];
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,?,'rootless',1002,100)")
        .bind(host.as_slice()).bind(&user).execute(&pool).await.unwrap();
    census_row(&pool, &user, 1, None, None).await;
    census_row(&pool, &user, 2, Some(5), None).await;
    census_row(&pool, &user, 3, None, Some(host.as_slice())).await;
    let (published, inventory) = watch::channel(SessionInventoryState::Pending);
    let close = || crate::terminal_census::close_ended(&auth, &pool, &inventory);
    assert_eq!(close().await, Ok(0), "a pending census closes nothing");
    published.send_replace(SessionInventoryState::Unavailable);
    assert_eq!(close().await, Ok(0), "an unavailable census closes nothing");
    assert_eq!(closed_at(&pool, gone[0]).await, None);
    published.send_replace(SessionInventoryState::Available(Arc::from([[1_u8; 16]])));
    assert_eq!(
        close().await,
        Ok(1),
        "only the unlisted open local row closes"
    );
    assert!(closed_at(&pool, gone[0]).await.is_some());
    assert_eq!(closed_at(&pool, 1).await, None, "a listed row stays open");
    assert_eq!(
        closed_at(&pool, 2).await,
        Some(5),
        "an earlier closure time is kept"
    );
    assert_eq!(
        closed_at(&pool, 3).await,
        None,
        "a remote host's row is not the local census's"
    );
    assert_eq!(
        close().await,
        Ok(0),
        "a second pass finds nothing left to close"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// The census close reads the census only once its write transaction holds
/// the lock, not when the write was queued. Here the census changes and a new
/// terminal's row commits while the close waits behind another write, as when
/// a terminal opens during the pass (the leg-B census lists a new shim before
/// its row is inserted). The waiting close must judge the new row against the
/// new census and leave it open, while still closing the row that is really
/// gone (#562).
#[tokio::test]
async fn census_close_on_the_writer_reads_the_census_under_the_write_lock() {
    let (pool, user, gone, auth, dir) = disk_database().await;
    let db = auth.database().unwrap().clone();
    let opened = [42_u8; 16];
    let (published, inventory) = watch::channel(SessionInventoryState::Available(Arc::from([])));
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let (holding, writer_held) = tokio::sync::oneshot::channel::<()>();
    // Hold the writer: this write waits for `release`, then does what an open
    // does in that window: publish the census with the new shim, then insert
    // its row, committed before the queued close runs.
    let open_user = user.clone();
    let held = tokio::spawn({
        let db = db.clone();
        async move {
            db.write(move |tx| {
                holding.send(()).unwrap();
                gate.recv().unwrap();
                published.send_replace(SessionInventoryState::Available(Arc::from([opened])));
                tx.execute(
                    "INSERT INTO terminal_sessions(id,user_id,created_at,last_seen) VALUES(?,?,1,1)",
                    infraternal_db::rusqlite::params![opened.as_slice(), open_user],
                )?;
                Ok::<_, infraternal_db::Error>(())
            })
            .await
        }
    });
    writer_held.await.unwrap();
    // Queue the close behind it while the census is still the old, empty one.
    let close = crate::terminal_census::close_ended_on_writer(&db, &inventory);
    tokio::pin!(close);
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(close.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    assert_eq!(
        close.await,
        Ok(1),
        "only the row that is really gone closes"
    );
    assert!(closed_at(&pool, gone[0]).await.is_some());
    assert_eq!(
        closed_at(&pool, opened[0]).await,
        None,
        "a queued close used the census it saw when queued and closed a new terminal"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// While every open row is still in the census (the open-storm case), a
/// census pass is read-only: it finishes while another connection holds
/// SQLite's write lock, which a write would wait out for the 5 s busy
/// timeout. Once a row is missing, the same pass does write and close it
/// (#562).
#[tokio::test]
async fn census_close_with_nothing_missing_takes_no_write_lock() {
    let (pool, _user, listed, auth, dir) = disk_database().await;
    let (published, inventory) =
        watch::channel(SessionInventoryState::Available(Arc::from([listed])));
    let mut lock = infraternal_plugin_api::storage::begin_immediate(&pool)
        .await
        .unwrap();
    let pass = tokio::time::timeout(
        Duration::from_secs(2),
        crate::terminal_census::close_ended(&auth, &pool, &inventory),
    )
    .await;
    assert_eq!(
        pass,
        Ok(Ok(0)),
        "a pass with nothing to close waited for the write lock"
    );
    sqlx::query("SELECT 1").execute(&mut *lock).await.unwrap();
    drop(lock);
    published.send_replace(SessionInventoryState::Available(Arc::from([])));
    assert_eq!(
        crate::terminal_census::close_ended(&auth, &pool, &inventory).await,
        Ok(1)
    );
    assert!(closed_at(&pool, listed[0]).await.is_some());
    let _ = std::fs::remove_dir_all(dir);
}
