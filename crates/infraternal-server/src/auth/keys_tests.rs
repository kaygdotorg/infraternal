//! Same-account inventory and fail-closed revocation on the real HTTP and SQLite paths.

use super::*;
use axum::http::StatusCode;

/// Give an account a synthetic API key with an explicit device and deadline.
async fn insert_key(
    pool: &SqlitePool,
    token: &str,
    person: &str,
    label: &str,
    scopes: &[&str],
    now: i64,
    hard_expires_at: i64,
) -> String {
    let id = hash(token);
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,?,?,?,?,?)")
        .bind(&id)
        .bind(person)
        .bind(label)
        .bind(json!(scopes).to_string())
        .bind(now)
        .bind(now + 3600)
        .bind(hard_expires_at)
        .execute(pool)
        .await
        .unwrap();
    id
}

/// A signed-in session with a closed admin window can revoke only its confirmed target.
#[tokio::test]
async fn browser_key_revocation_needs_the_name_and_a_live_session() {
    let f = fixture().await;
    let id = insert_key(
        &f.auth.pool,
        "target-a",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 7200,
    )
    .await;
    let other = insert_key(
        &f.auth.pool,
        "target-b",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 7200,
    )
    .await;
    insert_key(
        &f.auth.pool,
        "expired",
        &f.user,
        "past",
        &["status:read"],
        NOW,
        NOW - 1,
    )
    .await;
    sqlx::query("UPDATE sessions SET fresh=1")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    f.auth.set_test_http_time(NOW);
    let app = crate::auth::http::router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (status, _, list) = http_post_json_with_cookie(&app, "api-list", json!({}), &cookie).await;
    assert_eq!(status, StatusCode::OK);
    let keys = list["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(
        keys.iter()
            .all(|key| key["device"] == "runner" && key["expires_at"] == NOW + 3600)
    );
    let preview = async || {
        let (status, _, result) = http_post_json_with_cookie(
            &app,
            "api-revoke",
            json!({"id":id,"dry_run":true}),
            &cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["label"], "Revoke runner");
        result["review_token"].clone()
    };
    let same_person_other_session =
        tapped_session(&f.auth, &f.user, json!({"kind":"passkey.add"}), NOW).await;
    let other_cookie = format!("__Host-infraternal={same_person_other_session}");
    for (target, session) in [(&other, &cookie), (&id, &other_cookie)] {
        let receipt = preview().await;
        let (status, _, _) = http_post_json_with_cookie(
            &app,
            "api-revoke",
            json!({"id":target,"dry_run":false,"review_token":receipt}),
            session,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            f.auth
                .api_authorize("target-a", "status:read")
                .await
                .unwrap(),
            f.user
        );
        assert_eq!(
            f.auth
                .api_authorize("target-b", "status:read")
                .await
                .unwrap(),
            f.user
        );
    }
    let events = f.auth.revocation_events(&f.user);
    for changed in [true, false] {
        let receipt = preview().await;
        let input = json!({"id":id,"dry_run":false,"review_token":receipt});
        let (status, _, result) =
            http_post_json_with_cookie(&app, "api-revoke", input.clone(), &cookie).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["revoked"], changed);
        assert_eq!(
            http_post_json_with_cookie(&app, "api-revoke", input, &cookie)
                .await
                .0,
            StatusCode::BAD_REQUEST,
        );
    }
    assert!(events.has_changed().unwrap());
    assert!(
        f.auth
            .api_authorize("target-a", "status:read")
            .await
            .is_err()
    );
    assert_eq!(
        f.auth.api_list(&f.session, NOW).await.unwrap()[0]["id"],
        other
    );
    let success: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_audit WHERE action='keys.revoke' AND resource=?",
    )
    .bind(id)
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(success, 1);
}

/// A closed inactivity window cannot undo a confirmed revoke after the policy increases.
#[tokio::test]
async fn confirmed_revoke_tombstones_a_policy_inactive_key() {
    let f = fixture().await;
    let id = insert_key(
        &f.auth.pool,
        "policy-fixture",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    sqlx::query("UPDATE api_keys SET renewed_at=? WHERE token_hash=?")
        .bind(NOW - 3 * 86400)
        .bind(&id)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE server_settings SET api_key_lifetime_days=1")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    f.auth.set_test_http_time(NOW);
    let app = crate::auth::http::router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (status, _, review) =
        http_post_json_with_cookie(&app, "api-revoke", json!({"id":id,"dry_run":true}), &cookie)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(review["active"], false);
    assert_eq!(review["revocable"], true);
    let (status, _, result) = http_post_json_with_cookie(
        &app,
        "api-revoke",
        json!({"id":id,"dry_run":false,"review_token":review["review_token"]}),
        &cookie,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["revoked"], true);
    sqlx::query("UPDATE server_settings SET api_key_lifetime_days=365")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(
        f.auth
            .api_authorize("policy-fixture", "status:read")
            .await
            .is_err()
    );
}

/// Keep a newly revoked key's retry receipt for 90 days, even when its old deadline lapsed earlier.
#[cfg(feature = "remote")]
#[tokio::test]
async fn recent_revocation_survives_pruning_of_the_original_expiry() {
    let f = fixture().await;
    let id = insert_key(
        &f.auth.pool,
        "old-key-fixture",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    sqlx::query("UPDATE api_keys SET expires_at=? WHERE token_hash=?")
        .bind(NOW - 91 * 86_400)
        .bind(&id)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    revoke_fixture_key(&f.auth, &f.session, &id, NOW).await;
    crate::api_actions::prune_audit(&f.auth.pool, NOW + 1)
        .await
        .unwrap();
    let review = f
        .auth
        .api_revoke(&f.session, &id, true, None, NOW + 1)
        .await
        .unwrap()
        .expect("a newly revoked target must still be reviewable");
    let retry = f
        .auth
        .api_revoke(
            &f.session,
            &id,
            false,
            review["review_token"].as_str(),
            NOW + 1,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retry["revoked"], false);
    let (stamp, count): (i64, i64) = sqlx::query_as(
        "SELECT expires_at,(SELECT count(*) FROM mesh_audit WHERE action='keys.revoke' AND resource=?) FROM api_keys WHERE token_hash=?",
    ).bind(&id).bind(&id).fetch_one(&f.auth.pool).await.unwrap();
    assert_eq!((stamp, count), (NOW, 1));
}

/// The persisted high-water mark applies to key activity and leaves the browser session live.
#[tokio::test]
async fn future_api_key_clock_does_not_expire_a_live_browser_session() {
    let f = fixture().await;
    let id = insert_key(
        &f.auth.pool,
        "clock-fixture",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    sqlx::query("UPDATE server_settings SET api_key_time_high_water=?")
        .bind(NOW + SESSION + 3600)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
    assert_eq!(f.auth.api_list(&f.session, NOW).await.unwrap(), json!([]));
    let review = f
        .auth
        .api_revoke(&f.session, &id, true, None, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(review["active"], false);
    assert_eq!(review["revocable"], true);
    let outcome = f
        .auth
        .api_revoke(&f.session, &id, false, review["review_token"].as_str(), NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome["revoked"], true);
    let audit_time: i64 =
        sqlx::query_scalar("SELECT occurred_at FROM mesh_audit WHERE action='keys.revoke'")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(audit_time, NOW);
}

/// A caller clock that runs behind never revives an expired session or key.
#[tokio::test]
async fn a_clock_moved_back_never_extends_a_session_or_key() {
    let f = fixture().await;
    let lapsed = insert_key(
        &f.auth.pool,
        "lapsed-fixture",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    sqlx::query("UPDATE api_keys SET expires_at=? WHERE token_hash=?")
        .bind(NOW - 10)
        .bind(&lapsed)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE server_settings SET api_key_time_high_water=?")
        .bind(NOW)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    // The caller's clock is a day behind: the persisted high-water mark still wins for keys.
    assert_eq!(
        f.auth.api_list(&f.session, NOW - 86_400).await.unwrap(),
        json!([])
    );
    // A session whose expiry is already behind the real clock stays refused for an earlier `now`.
    sqlx::query("UPDATE sessions SET expires=?")
        .bind(1_000_000_000_i64)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(f.auth.api_list(&f.session, 999_999_999).await.is_err());
    assert!(
        f.auth
            .api_revoke(&f.session, &lapsed, true, None, 999_999_999)
            .await
            .is_err()
    );
}

/// Measurement, not a gate: key list and revoke with 100,000 accumulated Activity rows.
/// Run with `--ignored --nocapture`; each line is the median of 15 calls in milliseconds.
/// The Activity mix is the caller's other actions plus old and recent key receipts, so the
/// retention delete has rows to remove and the one-minute list receipt has rows to find.
#[tokio::test]
#[ignore = "measurement: prints timings for #741"]
async fn measure_key_actions_with_100k_activity_rows() {
    let f = fixture().await;
    sqlx::query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<100000) INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) SELECT ?, CASE WHEN i%10=0 THEN 'keys.list' WHEN i%10=1 THEN 'keys.revoke' ELSE 'terminal.open' END,'r',0,?-(i%200)*86400,'{}' FROM n")
        .bind(&f.user)
        .bind(NOW)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let median = |mut v: Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    let mut list = Vec::new();
    let mut revoke = Vec::new();
    for i in 0..15_i64 {
        // A later minute each time, so every list writes its receipt after looking for one.
        let t = std::time::Instant::now();
        f.auth.api_list(&f.session, NOW + i * 120).await.unwrap();
        list.push(t.elapsed().as_secs_f64() * 1e3);
        let id = insert_key(
            &f.auth.pool,
            &format!("measure-{i}"),
            &f.user,
            "runner",
            &["status:read"],
            NOW,
            NOW + 7200,
        )
        .await;
        // Make the hourly retention delete due, the worst case for the revoke.
        f.auth.key_audit_pruned_at.store(0, std::sync::atomic::Ordering::Relaxed);
        let review = f
            .auth
            .api_revoke(&f.session, &id, true, None, NOW + i * 120)
            .await
            .unwrap()
            .unwrap();
        let t = std::time::Instant::now();
        f.auth
            .api_revoke(
                &f.session,
                &id,
                false,
                review["review_token"].as_str(),
                NOW + i * 120,
            )
            .await
            .unwrap();
        revoke.push(t.elapsed().as_secs_f64() * 1e3);
    }
    eprintln!(
        "MEASURE activity_rows=100000 list_median_ms={:.3} revoke_commit_median_ms={:.3}",
        median(list),
        median(revoke)
    );
}

/// List bounded pages after filtering retained and expired rows in SQLite.
#[tokio::test]
async fn key_inventory_pages_filter_retained_rows_and_prune_old_activity() {
    let f = fixture().await;
    sqlx::query(
        r#"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10000)
         INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead)
         SELECT printf('fixture-%05d',i),?,'runner','["status:read"]',?,?,i<=9900 FROM n"#,
    )
    .bind(&f.user)
    .bind(NOW)
    .bind(NOW + 3600)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json)
         VALUES (?,'keys.revoke','old',0,?,'{}'),(?,'keys.revoke','recent',0,?,'{}'),
                (?,'mesh.node.name','unrelated',0,?,'{}')",
    )
    .bind(&f.user)
    .bind(NOW - 91 * 86400)
    .bind(&f.user)
    .bind(NOW)
    .bind(&f.user)
    .bind(NOW - 91 * 86400)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    f.auth.set_test_http_time(NOW);
    let app = crate::auth::http::router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (status, _, first) = http_post_json_with_cookie(&app, "api-list", json!({}), &cookie).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["keys"].as_array().unwrap().len(), 64);
    assert!(first["next_cursor"].is_i64());
    let (status, _, second) = http_post_json_with_cookie(
        &app,
        "api-list",
        json!({"after": first["next_cursor"]}),
        &cookie,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["keys"].as_array().unwrap().len(), 36);
    assert!(second["next_cursor"].is_null());
    assert_ne!(first["keys"][63]["id"], second["keys"][0]["id"]);
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT resource FROM mesh_audit WHERE resource<>'' ORDER BY resource")
            .fetch_all(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(audit, ["recent", "unrelated"]);
}

/// The production router uses the same scoped HTTP path for callers reporting CLI and MCP.
#[cfg(feature = "remote")]
#[tokio::test]
async fn bearer_key_review_binds_actor_and_target_and_revocation_closes_authority() {
    let _guard = SERIAL.lock().await;
    let directory = std::env::temp_dir().join(format!("keys-{}", rand::random::<u64>()));
    let (agent, _peer) = UnixStream::pair().unwrap();
    let (app, setup) = router_with_agent(
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: directory.clone(),
            public_origin: ORIGIN.to_owned(),
            web_root: None,
            tls: Some(TlsFiles {
                certificate: PathBuf::from("unused.crt"),
                private_key: PathBuf::from("unused.key"),
            }),
            behind_proxy: false,
            trusted_proxies: Vec::new(),
        },
        EmbeddedAgent::from_test_socket(agent),
    )
    .await
    .unwrap();
    let (person, _) = register_over_http(&app, &setup).await;
    let pool = SqlitePoolOptions::new()
        .connect_with(SqliteConnectOptions::new().filename(directory.join("infraternal.sqlite")))
        .await
        .unwrap();
    let now = crate::runtime::unix_seconds().unwrap();
    sqlx::query("INSERT INTO users(id,name,username,owner,recovery_hash) VALUES('other','other','other',0,'fixture')")
        .execute(&pool)
        .await
        .unwrap();
    let reader = insert_key(
        &pool,
        "reader",
        &person,
        "runner",
        &["keys:read"],
        now,
        now + 3600,
    )
    .await;
    let writer = insert_key(
        &pool,
        "writer",
        &person,
        "runner",
        &["keys:write"],
        now,
        now + 3600,
    )
    .await;
    let foreign = insert_key(
        &pool,
        "foreign",
        "other",
        "foreign",
        &["keys:read"],
        now,
        now + 3600,
    )
    .await;
    let call = |actor, action, input| key_action_request(&app, actor, action, input);
    let (status, value) = call("reader", "keys.list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["keys"].as_array().unwrap().len(), 2);
    let (status, _) = call("writer", "keys.list", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call("reader", "keys.revoke", json!({"id":writer,"dry_run":true})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let credential_shaped_id = "A".repeat(43);
    for id in [&foreign, &credential_shaped_id] {
        let (status, _) = call("writer", "keys.revoke", json!({"id":id,"dry_run":true})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _) = call(
        "writer",
        "keys.revoke",
        json!({"id":reader,"dry_run":false}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, reviewed) =
        call("writer", "keys.revoke", json!({"id":reader,"dry_run":true})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reviewed["device"], "runner");
    let (status, _) = call(
        "writer",
        "keys.revoke",
        json!({"id":writer,"dry_run":false,"review_token":reviewed["review_token"]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, reviewed) = call("writer", "keys.revoke", json!({"id":reader,"dry_run":true})).await;
    let commit = json!({"id":reader,"dry_run":false,"review_token":reviewed["review_token"]});
    sqlx::query("CREATE TRIGGER fail_key_audit BEFORE INSERT ON mesh_audit WHEN new.action='keys.revoke' BEGIN SELECT RAISE(ABORT,'fixture'); END")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        call("writer", "keys.revoke", commit).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        call("reader", "keys.list", json!({})).await.0,
        StatusCode::OK
    );
    sqlx::query("DROP TRIGGER fail_key_audit")
        .execute(&pool)
        .await
        .unwrap();
    let (_, reviewed) = call("writer", "keys.revoke", json!({"id":reader,"dry_run":true})).await;
    let commit = json!({"id":reader,"dry_run":false,"review_token":reviewed["review_token"]});
    let (status, result) = call("writer", "keys.revoke", commit).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["revoked"], true);
    assert_eq!(
        call("reader", "keys.list", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    let audit: (String, String) = sqlx::query_as(
        "SELECT resource,json_extract(detail_json,'$.source') FROM mesh_audit WHERE action='keys.revoke'",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(audit, (reader.clone(), "mcp".to_owned()));
    let targets: Vec<String> = sqlx::query_scalar(
        "SELECT target_id FROM api_action_audit WHERE action_id='keys.revoke' AND target_id IS NOT NULL",
    ).fetch_all(&pool).await.unwrap();
    assert_eq!(targets, [reader]);
    sqlx::query("UPDATE users SET removed_at=? WHERE id=?")
        .bind(now)
        .bind(person)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        call("writer", "keys.revoke", json!({"id":writer,"dry_run":true}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    drop(app);
    pool.close().await;
    std::fs::remove_dir_all(directory).unwrap();
}

/// Drive the real bearer adapter. The surface header affects audit attribution only.
#[cfg(feature = "remote")]
async fn key_action_request(
    app: &axum::Router,
    token: &str,
    action: &str,
    input: Value,
) -> (StatusCode, Value) {
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/v1/actions/{action}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header("infraternal-surface", "mcp")
        .body(axum::body::Body::from(input.to_string()))
        .unwrap();
    let reply = app.clone().oneshot(request).await.unwrap();
    let status = reply.status();
    let body = reply.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}
