//! Verify admin-window authority at the write boundary after a real WAL writer wait [D28, #108],
//! for a destructive edit and for changes that widen access (#733).
use super::*;

/// A held SQLite writer cannot preserve expired authority for a destructive edit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_mesh_tag_delete_refused_when_freshness_expires_during_writer_wait() {
    refused_when_freshness_expires_during_writer_wait(
        "mesh.tag.delete",
        br#"{"name":"protected"}"#,
    )
    .await;
}

/// Neither can it for a new network access rule (#733).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_grant_create_refused_when_freshness_expires_during_writer_wait() {
    refused_when_freshness_expires_during_writer_wait(
        "mesh.grant.create",
        br#"{"name":"late","from":{"Node":1},"to":{"Node":2},"both_ways":false}"#,
    )
    .await;
}

/// Neither can it for a new login access rule, which the mesh SSH plugin writes (#733).
#[cfg(all(feature = "ssh", feature = "remote"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_rule_add_refused_when_freshness_expires_during_writer_wait() {
    refused_when_freshness_expires_during_writer_wait(
        "mesh-ssh.login-rule-add",
        br#"{"subject":null,"account_kind":"named","account":"root","host":null}"#,
    )
    .await;
}

/// Send `action` while another writer holds the database, let the 15-minute window close during
/// the wait, and require a refusal that leaves no node, revision, rule or audit change.
async fn refused_when_freshness_expires_during_writer_wait(action: &str, input_json: &[u8]) {
    let _guard = SERIAL.lock().await;
    // Live SQLite data must not contend with compiler artifacts on the build disk.
    let root = std::env::temp_dir();
    let path = root.join(format!("mesh-fresh-wait-{}.sqlite", Uuid::new_v4()));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    let (auth, token) = empty_with_pool(pool).await;
    let f = fixture_with_bootstrap(auth, token).await;
    let (f, address, server) = socket_fixture_from_fixture(f, Some(Duration::from_secs(2))).await;
    sqlx::query("INSERT INTO mesh_nodes(id,name,public_key) VALUES (1,'protected-host',?)")
        .bind([1_u8; 32].as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_nodes(id,name,public_key) VALUES (2,'peer',?)")
        .bind([2_u8; 32].as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mesh_tags(name,created_at) VALUES ('protected',1)")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let cookie = format!("__Host-infraternal={}", f.session);
    let (mut socket, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "mesh-fresh-wait-review",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    let now = crate::websocket::now_seconds().unwrap();
    // Two seconds before the browser's admin window (D333) closes.
    let age = infraternal_plugin_api::ADMIN_WINDOW_SECONDS - 2;
    sqlx::query("UPDATE sessions SET fresh=?,expires=?")
        .bind(now - age)
        .bind(now + 30 * 86400)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(f.auth.fresh_session(&f.session, now).await.is_ok());
    let mut writer = f.auth.pool.begin().await.unwrap();
    sqlx::query("UPDATE mesh_state SET revision=revision WHERE singleton=1")
        .execute(&mut *writer)
        .await
        .unwrap();
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 901,
            action_id: action,
            input_json,
        },
    )
    .await;
    // Freshness expires while SQLite refuses all writers. Independent WAL
    // readers remain available, so the socket retains ordinary authority.
    while crate::websocket::now_seconds().unwrap() <= now + 2 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    writer.rollback().await.unwrap();
    let wire = read_client_frame(&mut socket).await;
    let Frame::Result {
        call_id: 901,
        ok,
        json,
    } = decode_muxed_frame(&wire).unwrap().frame
    else {
        panic!("missing result for {action}");
    };
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_nodes")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    let protected_tag: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mesh_tags WHERE name='protected')")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM mesh_state")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM mesh_audit")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    let rules: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM mesh_grants)+(SELECT count(*) FROM login_rules WHERE account='root')",
    )
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    let completed = crate::websocket::now_seconds().unwrap();
    assert!(f.auth.fresh_session(&f.session, completed).await.is_err());
    println!(
        "fresh_age_at_admission_s={age} fresh_age_at_completion_s={} ok={ok} result={} remaining={remaining} revision={revision} audits={audits} rules={rules}",
        completed - (now - age),
        String::from_utf8_lossy(json)
    );
    server.abort();
    f.auth.pool.close().await;
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    assert!(!ok, "fresh authority expired before {action} committed");
    assert_eq!(
        serde_json::from_slice::<Value>(json).unwrap()["error"],
        "confirm with your passkey again"
    );
    assert!(protected_tag, "the protected tag remains after refusal");
    assert_eq!((remaining, revision, audits, rules), (2, 0, 0, 0));
}
