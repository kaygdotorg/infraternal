//! Same-account inventory and fail-closed revocation on the real HTTP and SQLite paths.

use super::*;
use crate::auth::keys::KeyPrune;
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
    let token_hash = hash(token);
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,?,?,?,?,?)")
        .bind(&token_hash)
        .bind(person)
        .bind(label)
        .bind(json!(scopes).to_string())
        .bind(now)
        .bind(now + 3600)
        .bind(hard_expires_at)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query_scalar("SELECT id FROM api_keys WHERE token_hash=?")
        .bind(token_hash)
        .fetch_one(pool)
        .await
        .unwrap()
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
    let expired = insert_key(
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
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let (status, _, list) = http_post_json_with_cookie(&app, "api-list", json!({}), &cookie).await;
    assert_eq!(status, StatusCode::OK);
    let keys = list["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3);
    assert_eq!(
        keys.iter().filter(|key| key["state"] == "active").count(),
        2
    );
    assert_eq!(keys.iter().filter(|key| key["state"] == "ended").count(), 1);
    assert!(keys.iter().all(|key| key["name"] == key["device"]));
    let ended = keys.iter().find(|key| key["id"] == expired).unwrap();
    assert_eq!(ended["reason"], "expired");
    assert_eq!(ended["ended_at"], NOW - 1);
    assert_eq!(ended["ended_by"], "system");
    let expired_hash = hash("expired");
    let expired_verifier_remains: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE token_hash=?)")
            .bind(expired_hash)
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(!expired_verifier_remains);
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
    let other_cookie = format!("__Host-infraternal-session-0-1={same_person_other_session}");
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
    let listed = f.auth.api_list(&f.session, NOW).await.unwrap();
    let listed = listed.as_array().unwrap();
    assert!(
        listed
            .iter()
            .any(|key| key["id"] == other && key["state"] == "active")
    );
    assert!(
        listed
            .iter()
            .any(|key| key["id"] == id && key["reason"] == "revoked")
    );
    let revoked = listed.iter().find(|key| key["id"] == id).unwrap();
    assert_eq!(revoked["ended_at"], NOW);
    assert_eq!(revoked["ended_by"], f.user);
    let target_hash_remains: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE token_hash=?)")
            .bind(hash("target-a"))
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(!target_hash_remains);
    let success: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_audit WHERE action='keys.revoke' AND resource=?",
    )
    .bind(id)
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(success, 1);
}

/// A key past the inactivity deadline expires and stays ended after the policy increases.
#[tokio::test]
async fn policy_inactive_key_ends_without_revocation_and_cannot_be_resurrected() {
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
    sqlx::query("UPDATE api_keys SET renewed_at=? WHERE id=?")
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
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let (status, _, review) =
        http_post_json_with_cookie(&app, "api-revoke", json!({"id":id,"dry_run":true}), &cookie)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(review["active"], false);
    assert_eq!(review["revocable"], false);
    let (status, _, result) = http_post_json_with_cookie(
        &app,
        "api-revoke",
        json!({"id":id,"dry_run":false,"review_token":review["review_token"]}),
        &cookie,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["revoked"], false);
    let ended: (String, String) =
        sqlx::query_as("SELECT reason,ended_by FROM api_key_ended WHERE id=?")
            .bind(&id)
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(ended, ("expired".into(), "system".into()));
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

/// Keep new ended metadata for 90 days even when the key's old deadline lapsed earlier.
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
    revoke_fixture_key(&f.auth, &f.session, &id, NOW).await;
    sqlx::query("UPDATE api_key_ended SET expires_at=? WHERE id=?")
        .bind(NOW - 91 * 86_400)
        .bind(&id)
        .execute(&f.auth.pool)
        .await
        .unwrap();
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
        "SELECT ended_at,(SELECT count(*) FROM mesh_audit WHERE action='keys.revoke' AND resource=?) FROM api_key_ended WHERE id=?",
    ).bind(&id).bind(&id).fetch_one(&f.auth.pool).await.unwrap();
    assert_eq!((stamp, count), (NOW, 1));
}

/// Keep ended metadata for the same 90 days as its audit record, then remove it.
#[tokio::test]
async fn ended_key_metadata_uses_the_audit_retention_window() {
    let f = fixture().await;
    let old = insert_key(
        &f.auth.pool,
        "old-ended-key",
        &f.user,
        "old",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    let recent = insert_key(
        &f.auth.pool,
        "recent-ended-key",
        &f.user,
        "recent",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    revoke_fixture_key(&f.auth, &f.session, &old, NOW).await;
    revoke_fixture_key(&f.auth, &f.session, &recent, NOW).await;
    sqlx::query("UPDATE api_key_ended SET ended_at=? WHERE id=?")
        .bind(NOW - 91 * 86_400)
        .bind(&old)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE api_key_ended SET ended_at=? WHERE id=?")
        .bind(NOW - 89 * 86_400)
        .bind(&recent)
        .execute(&f.auth.pool)
        .await
        .unwrap();

    *f.auth.key_prune.anchor.lock().unwrap() = KeyPrune::anchored(NOW, Instant::now())
        .anchor
        .into_inner()
        .unwrap();
    f.auth.prune_key_activity(NOW, usize::MAX).await.unwrap();
    let retained: Vec<String> = sqlx::query_scalar("SELECT id FROM api_key_ended ORDER BY id")
        .fetch_all(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(retained, [recent]);
}

/// A future key deadline does not use the future value to expire retained end metadata.
#[tokio::test]
async fn a_future_key_clock_does_not_drop_recent_end_metadata() {
    let f = fixture().await;
    *f.auth.key_prune.anchor.lock().unwrap() = KeyPrune::anchored(NOW, Instant::now())
        .anchor
        .into_inner()
        .unwrap();
    let id = insert_key(
        &f.auth.pool,
        "future-clock-expired-key",
        &f.user,
        "future",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    let terminal_now = NOW + 200 * 86_400;
    let retention_now = f.auth.trusted_key_retention_time(terminal_now);
    let mut tx = infraternal_plugin_api::storage::begin_immediate(&f.auth.pool)
        .await
        .unwrap();
    super::super::keys::archive_terminal_keys(&mut tx, &f.user, terminal_now, retention_now)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let ended: (String, i64) =
        sqlx::query_as("SELECT reason,ended_at FROM api_key_ended WHERE id=?")
            .bind(&id)
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(ended, ("expired".into(), NOW + 3600));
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
    let listed = f.auth.api_list(&f.session, NOW).await.unwrap();
    let listed = listed.as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], id);
    assert_eq!(listed[0]["state"], "ended");
    assert_eq!(listed[0]["reason"], "expired");
    let review = f
        .auth
        .api_revoke(&f.session, &id, true, None, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(review["active"], false);
    assert_eq!(review["revocable"], false);
    let outcome = f
        .auth
        .api_revoke(&f.session, &id, false, review["review_token"].as_str(), NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome["revoked"], false);
    let hash_remains: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE token_hash=?)")
            .bind(hash("clock-fixture"))
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(!hash_remains);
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
    sqlx::query("UPDATE api_keys SET expires_at=? WHERE id=?")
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
    let listed = f.auth.api_list(&f.session, NOW - 86_400).await.unwrap();
    let listed = listed.as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], lapsed);
    assert_eq!(listed[0]["state"], "ended");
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
        f.auth
            .key_audit_pruned_at
            .store(0, std::sync::atomic::Ordering::Relaxed);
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

/// A host clock set back never extends a browser session: the process keeps the latest time
/// it saw. A future API-key clock is separate and does not shorten sessions (see the test above).
#[tokio::test]
async fn a_host_clock_set_back_never_extends_a_browser_session() {
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET expires=?")
        .bind(NOW + 100)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    // A live read would slide the deadline, so the first read is already past it.
    assert!(f.auth.api_list(&f.session, NOW + 200).await.is_err());
    // The clock goes back inside the old window: still refused, for both session paths.
    assert!(f.auth.api_list(&f.session, NOW + 10).await.is_err());
    assert!(f.auth.session(&f.session, NOW + 10).await.is_err());
}

/// A key seen as expired stays expired when a later read has an earlier clock, and the floor
/// reaches the database with the next write, not with the reads.
#[tokio::test]
async fn a_key_seen_expired_never_reappears_and_reads_do_not_write() {
    let f = fixture().await;
    let id = insert_key(
        &f.auth.pool,
        "floor-fixture",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 3600,
    )
    .await;
    let other = insert_key(
        &f.auth.pool,
        "floor-other",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 90_000,
    )
    .await;
    sqlx::query("UPDATE api_keys SET expires_at=? WHERE id=?")
        .bind(NOW + 90_000)
        .bind(&other)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE server_settings SET api_key_time_high_water=?")
        .bind(NOW)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let stored = async || -> i64 {
        sqlx::query_scalar("SELECT api_key_time_high_water FROM server_settings")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap()
    };
    // Seen as expired through a review first: a read, so the database is not written.
    let review = f
        .auth
        .api_revoke(&f.session, &id, true, None, NOW + 7200)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(review["active"], false);
    assert_eq!(stored().await, NOW, "a review must not write the key floor");
    // The list writes its once-a-minute receipt, and the floor goes with that write.
    let listed = f.auth.api_list(&f.session, NOW + 7200).await.unwrap();
    let listed = listed.as_array().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .any(|key| key["id"] == id && key["state"] == "ended")
    );
    assert_eq!(stored().await, NOW + 7200);
    // The clock returns to the earlier time: the expired key is not active again.
    let listed = f.auth.api_list(&f.session, NOW).await.unwrap();
    let listed = listed.as_array().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .any(|key| key["id"] == id && key["state"] == "ended")
    );
    let review = f
        .auth
        .api_revoke(&f.session, &id, true, None, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(review["active"], false);
    // The next write persists the floor.
    revoke_fixture_key(&f.auth, &f.session, &other, NOW).await;
    assert!(stored().await >= NOW + 7200);
}

/// Add one Activity row; rows are numbered in insertion order, as production writes them.
async fn audit_row(pool: &SqlitePool, user: &str, action: &str, resource: &str, at: i64) {
    sqlx::query("INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) VALUES(?,?,?,0,?,'{}')")
        .bind(user)
        .bind(action)
        .bind(resource)
        .bind(at)
        .execute(pool)
        .await
        .unwrap();
}

/// Resources of the rows still in Activity, in row order.
async fn audit_resources(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar("SELECT resource FROM mesh_audit ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// The prune deletes old key rows in bounded batches and leaves recent and unrelated rows.
#[tokio::test]
async fn key_activity_prune_works_in_bounded_batches() {
    let f = fixture().await;
    sqlx::query("DELETE FROM mesh_audit")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let old = NOW - 91 * 86_400;
    for i in 0..1_000 {
        audit_row(&f.auth.pool, &f.user, "keys.list", "old-key", old + i).await;
        if i % 3 == 0 {
            audit_row(
                &f.auth.pool,
                &f.user,
                "mesh.node.name",
                "old-other",
                old + i,
            )
            .await;
        }
    }
    for _ in 0..50 {
        audit_row(&f.auth.pool, &f.user, "keys.revoke", "recent", NOW).await;
    }
    let before = audit_resources(&f.auth.pool).await.len();
    // One batch reads 200 rows, so it deletes fewer than 200 and says that rows remain.
    assert!(f.auth.prune_key_activity(NOW, 1).await.unwrap());
    let after_one = audit_resources(&f.auth.pool).await.len();
    assert!(before - after_one > 0 && before - after_one <= 200);
    assert!(!f.auth.prune_key_activity(NOW, usize::MAX).await.unwrap());
    let left = audit_resources(&f.auth.pool).await;
    assert!(left.iter().all(|r| r != "old-key"));
    assert_eq!(left.iter().filter(|r| *r == "old-other").count(), 334);
    assert_eq!(left.iter().filter(|r| *r == "recent").count(), 50);
}

/// A row behind a newer one waits; nothing recent is ever deleted; ids reused after the table
/// emptied are still read.
#[tokio::test]
async fn key_activity_prune_handles_out_of_order_rows_and_reused_ids() {
    let f = fixture().await;
    sqlx::query("DELETE FROM mesh_audit")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let old = NOW - 91 * 86_400;
    audit_row(&f.auth.pool, &f.user, "keys.list", "front-old", old).await;
    audit_row(&f.auth.pool, &f.user, "keys.list", "recent", NOW - 10).await;
    audit_row(&f.auth.pool, &f.user, "keys.list", "behind-old", old).await;
    f.auth.prune_key_activity(NOW, usize::MAX).await.unwrap();
    // The old row behind the recent one is not read yet, and the recent row stays.
    assert_eq!(
        audit_resources(&f.auth.pool).await,
        ["recent", "behind-old"]
    );
    // Time passes: the front has aged, so both go. The anchor follows the test's clock step.
    *f.auth.key_prune.anchor.lock().unwrap() = (NOW + 91 * 86_400, Instant::now());
    f.auth
        .prune_key_activity(NOW + 91 * 86_400, usize::MAX)
        .await
        .unwrap();
    assert_eq!(audit_resources(&f.auth.pool).await, Vec::<String>::new());
    // The table emptied; new rows reuse low ids and are still pruned.
    audit_row(&f.auth.pool, &f.user, "keys.revoke", "reused", old).await;
    f.auth.prune_key_activity(NOW, usize::MAX).await.unwrap();
    assert_eq!(audit_resources(&f.auth.pool).await, Vec::<String>::new());
}

/// Random orders of old and recent rows: a recent row is never deleted, and every key row
/// before the first recent row is.
#[tokio::test]
async fn key_activity_prune_never_deletes_a_recent_row() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    for trial in 0..20 {
        let f = fixture().await;
        sqlx::query("DELETE FROM mesh_audit")
            .execute(&f.auth.pool)
            .await
            .unwrap();
        let mut rows = Vec::new();
        for i in 0..700 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let recent = (seed >> 33).is_multiple_of(20) && i > 300 || i > 600;
            let key = !(seed >> 40).is_multiple_of(3);
            let at = if recent { NOW - 5 } else { NOW - 91 * 86_400 };
            let action = if key { "keys.list" } else { "mesh.node.name" };
            audit_row(&f.auth.pool, &f.user, action, &format!("r{i}"), at).await;
            rows.push((format!("r{i}"), key, recent));
        }
        f.auth.prune_key_activity(NOW, usize::MAX).await.unwrap();
        let left = audit_resources(&f.auth.pool).await;
        let first_recent = rows.iter().position(|row| row.2).unwrap();
        for (i, (name, key, recent)) in rows.iter().enumerate() {
            let kept = left.contains(name);
            if *recent || !key || i >= first_recent {
                assert!(kept, "trial {trial}: {name} must stay");
            } else {
                assert!(
                    !kept,
                    "trial {trial}: {name} is old, a key row, and before the first recent row"
                );
            }
        }
    }
}

/// The prune acts on `min(now, M0 + elapsed + 1 day)`: a wrong-future clock ages rows out no
/// faster than real time, on every request, and a clock that is behind is used as it is.
#[tokio::test]
async fn key_activity_prune_trusts_the_anchor_not_a_wrong_future_clock() {
    let f = fixture().await;
    sqlx::query("DELETE FROM mesh_audit")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let m0 = NOW;
    *f.auth.key_prune.anchor.lock().unwrap() = KeyPrune::anchored(m0, Instant::now())
        .anchor
        .into_inner()
        .unwrap();
    assert_eq!(f.auth.key_prune.trusted(NOW - 100), NOW - 100);
    assert_eq!(f.auth.key_prune.trusted(NOW + 3600), NOW + 3600);
    assert!(f.auth.key_prune.trusted(NOW + 5 * 86_400) <= NOW + 86_400 + 5);
    // 91 days old: past the limit at any believable time. 85 days old: past it only if the
    // wrong time (+5 days) is believed.
    audit_row(
        &f.auth.pool,
        &f.user,
        "keys.list",
        "old-91",
        NOW - 91 * 86_400,
    )
    .await;
    audit_row(
        &f.auth.pool,
        &f.user,
        "keys.list",
        "old-85",
        NOW - 85 * 86_400,
    )
    .await;
    audit_row(&f.auth.pool, &f.user, "keys.list", "recent", NOW).await;
    // Two requests in a row at the wrong time, with the rows they write: neither over-prunes.
    for request in 0..2 {
        f.auth
            .prune_key_activity(NOW + 5 * 86_400 + request, usize::MAX)
            .await
            .unwrap();
        let left = audit_resources(&f.auth.pool).await;
        assert_eq!(left, ["old-85", "recent"], "request {request}");
    }
}

/// The start-up read of the newest Activity time walks the primary key from the end: it does
/// not scan the table the way `MAX(occurred_at)` does (no index serves that column).
#[tokio::test]
async fn newest_activity_read_uses_the_primary_key_not_a_scan() {
    let f = fixture().await;
    // The literal below is the production statement; the assert keeps the two in step.
    assert_eq!(
        super::super::keys::NEWEST_ACTIVITY_SQL,
        "SELECT MAX(occurred_at) FROM (SELECT occurred_at FROM mesh_audit ORDER BY id DESC LIMIT 1000)"
    );
    let rows = sqlx::query("EXPLAIN QUERY PLAN SELECT MAX(occurred_at) FROM (SELECT occurred_at FROM mesh_audit ORDER BY id DESC LIMIT 1000)")
        .fetch_all(&f.auth.pool)
        .await
        .unwrap();
    let text: Vec<String> = rows
        .iter()
        .map(|row| row.get::<String, _>("detail"))
        .collect();
    eprintln!("PLAN newest-activity: {text:?}");
    assert!(
        text.iter().any(|line| line.contains("SCAN mesh_audit")),
        "{text:?}"
    );
    assert!(
        text.iter().all(|line| !line.contains("TEMP B-TREE")),
        "ordering by the primary key must not sort: {text:?}"
    );
    let full = sqlx::query("EXPLAIN QUERY PLAN SELECT MAX(occurred_at) FROM mesh_audit")
        .fetch_all(&f.auth.pool)
        .await
        .unwrap();
    let full: Vec<String> = full
        .iter()
        .map(|row| row.get::<String, _>("detail"))
        .collect();
    eprintln!("PLAN max-occurred-at: {full:?}");
    assert!(
        full.iter()
            .all(|line| !line.contains("USING INDEX") && !line.contains("USING COVERING INDEX")),
        "{full:?}"
    );
}

/// The constructor anchors at the newest stored time, or the start time when nothing is stored.
#[tokio::test]
async fn key_prune_anchor_is_the_newest_stored_activity_time() {
    let f = fixture().await;
    sqlx::query("DELETE FROM mesh_audit")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let empty = KeyPrune::at_start(&f.auth.pool).await.unwrap();
    assert!(empty.anchor.lock().unwrap().0 > 1_700_000_000);
    audit_row(&f.auth.pool, &f.user, "keys.list", "a", NOW - 50).await;
    audit_row(&f.auth.pool, &f.user, "mesh.node.name", "b", NOW - 10).await;
    let stored = KeyPrune::at_start(&f.auth.pool).await.unwrap();
    assert_eq!(stored.anchor.lock().unwrap().0, NOW - 10);
}

/// A prune that fails after the caller's change committed neither fails that change nor skips
/// what follows it.
#[tokio::test]
async fn a_failing_prune_does_not_fail_a_committed_revoke() {
    let f = fixture().await;
    sqlx::query("DELETE FROM mesh_audit")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    audit_row(&f.auth.pool, &f.user, "keys.list", "old", NOW - 91 * 86_400).await;
    sqlx::query("CREATE TRIGGER no_delete BEFORE DELETE ON mesh_audit BEGIN SELECT RAISE(ABORT,'blocked'); END")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let id = insert_key(
        &f.auth.pool,
        "prune-fails",
        &f.user,
        "runner",
        &["status:read"],
        NOW,
        NOW + 7200,
    )
    .await;
    f.auth
        .key_audit_pruned_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    revoke_fixture_key(&f.auth, &f.session, &id, NOW).await;
    assert!(
        f.auth
            .api_authorize("prune-fails", "status:read")
            .await
            .is_err()
    );
}

/// A prune whose caller is dropped mid-way releases the right to prune.
#[tokio::test]
async fn a_dropped_prune_releases_the_running_flag() {
    let f = fixture().await;
    sqlx::query("DELETE FROM mesh_audit")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    for i in 0..2_000 {
        audit_row(
            &f.auth.pool,
            &f.user,
            "keys.list",
            "old",
            NOW - 91 * 86_400 + i,
        )
        .await;
    }
    let cancelled = tokio::time::timeout(
        Duration::from_millis(8),
        f.auth.prune_key_activity(NOW, usize::MAX),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the prune must still be running when it is dropped"
    );
    assert!(
        !f.auth
            .key_prune
            .running
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(!f.auth.prune_key_activity(NOW, usize::MAX).await.unwrap());
    assert_eq!(audit_resources(&f.auth.pool).await, Vec::<String>::new());
}

/// Another session lookup honors the process floor, and one actor cannot fill the review table.
#[tokio::test]
async fn other_session_lookups_honor_the_floor_and_dry_runs_are_bounded() {
    let f = fixture().await;
    sqlx::query("UPDATE sessions SET expires=?")
        .bind(NOW + 100)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(f.auth.session(&f.session, NOW + 200).await.is_err());
    assert!(
        f.auth
            .cookie_state(&f.session, NOW + 10)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.auth
            .admission_session(&f.session, NOW + 10, ())
            .await
            .unwrap()
            .is_none()
    );
    let mut reviews = super::super::reviews::Reviews::default();
    let issued = (0..40)
        .filter(|i| {
            reviews
                .issue("one-actor", "keys.revoke", format!("id{i}"), NOW)
                .is_some()
        })
        .count();
    assert_eq!(issued, 16);
    assert!(
        reviews
            .issue("other-actor", "keys.revoke", "id".into(), NOW)
            .is_some()
    );
}

/// Nearest-rank percentile of sorted microsecond samples, `per_mille` out of 1,000.
fn percentile_us(sorted: &[u128], per_mille: usize) -> u128 {
    sorted[(sorted.len() * per_mille / 1_000).min(sorted.len() - 1)]
}

/// Measurement, not a gate (#741): how long another route's write waits while a key revoke
/// commits, with and without the hourly Activity delete, on an on-disk WAL database with
/// 100,000 and 1,000,000 Activity rows. A probe commits one trivial write every 2 ms on the
/// same file; each trial runs one revoke 100 ms in, and the delete is made due or not due.
/// Run with `--ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: prints timings for #741"]
async fn measure_concurrent_writer_during_key_activity_delete() {
    let _guard = SERIAL.lock_for_measurement().await;
    for rows in [100_000_i64, 1_000_000] {
        let (pool, path) = disk_pool("keys-prune-bench").await;
        let (auth, token) = empty_with_pool(pool).await;
        let f = fixture_with_bootstrap(auth, token).await;
        let db = f.auth.database().expect("on-disk Auth").clone();
        // Recent traffic of mixed kinds, plus 1% key receipts past the 90-day bound.
        let seed = |count: i64| {
            sqlx::query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1) INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) SELECT ?2, CASE WHEN i%100=0 THEN 'keys.list' WHEN i%10=0 THEN 'keys.revoke' ELSE 'terminal.open' END,'r',0, CASE WHEN i%100=0 THEN ?3-91*86400 ELSE ?3-(i%80)*86400 END,'{}' FROM n")
                .bind(count)
                .bind(f.user.clone())
                .bind(NOW)
        };
        seed(rows).execute(&f.auth.pool).await.unwrap();
        for with_delete in [false, true] {
            let mut waits: Vec<u128> = Vec::new();
            let mut revoke_ms: Vec<f64> = Vec::new();
            for trial in 0..5_i64 {
                if with_delete {
                    // Refill the one-percent the previous trial removed.
                    seed(rows / 100).execute(&f.auth.pool).await.unwrap();
                }
                let id = insert_key(
                    &f.auth.pool,
                    &format!("prune-{rows}-{with_delete}-{trial}"),
                    &f.user,
                    "runner",
                    &["status:read"],
                    NOW,
                    NOW + 7200,
                )
                .await;
                let review = f
                    .auth
                    .api_revoke(&f.session, &id, true, None, NOW)
                    .await
                    .unwrap()
                    .unwrap();
                f.auth.key_audit_pruned_at.store(
                    if with_delete { 0 } else { NOW },
                    std::sync::atomic::Ordering::Relaxed,
                );
                let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let probe = {
                    let (stop, db) = (stop.clone(), db.clone());
                    tokio::spawn(async move {
                        let mut waits = Vec::new();
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                            let began = Instant::now();
                            db.write(|tx| {
                                tx.execute(
                                    "UPDATE session_login_sequence SET value=value WHERE singleton=1",
                                    [],
                                )?;
                                Ok::<_, infraternal_db::Error>(())
                            })
                            .await
                            .unwrap();
                            waits.push(began.elapsed().as_micros());
                            // sleep: paces the writer probe at about 500 writes per second.
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        waits
                    })
                };
                // sleep: let the probe collect a quiet baseline before the revoke.
                tokio::time::sleep(Duration::from_millis(100)).await;
                let began = Instant::now();
                f.auth
                    .api_revoke(&f.session, &id, false, review["review_token"].as_str(), NOW)
                    .await
                    .unwrap();
                revoke_ms.push(began.elapsed().as_secs_f64() * 1e3);
                // The remainder of a large backlog runs in a task: keep probing until it ends.
                while f
                    .auth
                    .key_prune
                    .running
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    // sleep: poll for the end of the background prune.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // sleep: collect probe writes after the prune too.
                tokio::time::sleep(Duration::from_millis(100)).await;
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                waits.extend(probe.await.unwrap());
            }
            waits.sort_unstable();
            revoke_ms.sort_by(f64::total_cmp);
            println!(
                "PRUNE_BENCH rows={rows} hourly_delete={with_delete} probe_n={} p50_us={} p99_us={} max_us={} revoke_median_ms={:.1}",
                waits.len(),
                percentile_us(&waits, 500),
                percentile_us(&waits, 990),
                waits.last().copied().unwrap_or(0),
                revoke_ms[revoke_ms.len() / 2]
            );
        }
        f.auth.close_database().await;
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// List bounded pages after filtering retained and expired rows in SQLite.
#[tokio::test]
async fn key_inventory_pages_filter_retained_rows_and_prune_old_activity() {
    let f = fixture().await;
    sqlx::query(
        r#"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10000)
         INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead)
         SELECT printf('fixture-%05d',i),?,'runner','["status:read"]',?,
                CASE WHEN i<=9900 THEN ?-91*86400 ELSE ? END,i<=9900 FROM n"#,
    )
    .bind(&f.user)
    .bind(NOW)
    .bind(NOW)
    .bind(NOW + 3600)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    // The prune reads from the oldest row and stops at the first recent one, so the fixture's own
    // recent sign-up rows would shield the old row below; production keeps old rows in front.
    sqlx::query("DELETE FROM mesh_audit")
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
    // A recent row just before the request's own, as on a server in use: the first prune of a
    // process trusts the clock only when the previous row is at most a day behind it.
    audit_row(&f.auth.pool, &f.user, "mesh.node.name", "", NOW - 5).await;
    f.auth.set_test_http_time(NOW);
    let app = crate::auth::http::router(f.auth.clone());
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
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
    let directory = std::env::temp_dir().join(format!("keys-{}", rand::random::<u64>()));
    let (agent, _peer) = UnixStream::pair().unwrap();
    let (app, setup) = router_with_agent(
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: directory.clone(),
            public_origin: ORIGIN.to_owned(),
            passkey_domain: None,
            web_root: None,
            tls: Some(TlsFiles {
                certificate: PathBuf::from("unused.crt"),
                private_key: PathBuf::from("unused.key"),
            }),
            behind_proxy: false,
            trusted_proxies: Vec::new(),
            inherited: crate::InheritedListeners::default(),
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
    let unknown_public_id = "a".repeat(64);
    for id in [&foreign, &unknown_public_id] {
        let (status, _) = call("writer", "keys.revoke", json!({"id":id,"dry_run":true})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    // A digest-shaped ID belongs only to join keys; for any other account it is unknown.
    let digest_shaped_id = "A".repeat(43);
    assert_eq!(
        call(
            "writer",
            "keys.revoke",
            json!({"id":digest_shaped_id,"dry_run":true}),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let malformed_id = "A".repeat(42);
    assert_eq!(
        call(
            "writer",
            "keys.revoke",
            json!({"id":malformed_id,"dry_run":true}),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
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
