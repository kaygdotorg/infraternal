//! D423 browser admin windows. The window counts from the passkey tap; ordinary use never
//! resets it, and per-action changes still spend their own tap.
use super::*;

/// One tap opens the default 60-minute window. Ordinary requests do not extend its end.
#[tokio::test]
async fn one_tap_opens_a_sixty_minute_admin_window() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    for elapsed in [0, 299, 900, 1800, 3599] {
        assert!(
            f.auth
                .fresh_session(&f.session, NOW + elapsed)
                .await
                .is_ok(),
            "admin actions {elapsed} s after the tap"
        );
    }
    assert!(matches!(
        f.auth.fresh_session(&f.session, NOW + 3600).await,
        Err(Error::FreshRequired)
    ));
}

/// The owner spends an exact tap for the new value, and earlier sessions immediately use it.
#[tokio::test]
async fn shortening_the_admin_window_applies_to_an_existing_session() {
    use axum::http::StatusCode;
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let now = NOW + 600;
    f.auth.set_test_http_time(now);
    let app = router(f.auth.clone());
    let cookie = format!("__Host-infraternal={}", f.session);
    let (_, _, body) =
        http_post_json_with_cookie(&app, "security-settings", json!({}), &cookie).await;
    assert_eq!(body["admin_window_minutes"], 60);

    for invalid in [json!(4), json!(1441), json!(5.5), json!("60"), Value::Null] {
        assert_eq!(
            http_post_json_with_cookie(
                &app,
                "security-settings-update",
                json!({"admin_window_minutes": invalid}),
                &cookie,
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    let update = json!({"admin_window_minutes": 5});
    assert_eq!(
        http_post_json_with_cookie(&app, "security-settings-update", update.clone(), &cookie)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    f.auth.fresh_session(&f.session, now).await.unwrap();
    let editor = tapped_session(
        &f.auth,
        &f.user,
        json!({"kind":"security.admin-window","admin_window_minutes":5}),
        now,
    )
    .await;
    let editor_cookie = format!("__Host-infraternal={editor}");
    assert_eq!(
        http_post_json_with_cookie(
            &app,
            "security-settings-update",
            update.clone(),
            &editor_cookie
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        http_post_json_with_cookie(&app, "security-settings-update", update, &editor_cookie)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let restored = super::super::security_settings::load_admin_window(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(restored.seconds(), 300);
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT detail_json FROM mesh_audit WHERE action='security.admin-window' AND user_id=?",
    )
    .bind(&f.user)
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(events.len(), 1);
    let audit: Value = serde_json::from_str(&events[0]).unwrap();
    assert_eq!(
        audit,
        json!({"admin_window_minutes": 5, "previous_minutes": 60})
    );
    assert!(matches!(
        f.auth.fresh_session(&f.session, now).await,
        Err(Error::FreshRequired)
    ));
}

/// D333 and D336: the admin window never covers a per-action change. Ten minutes into the
/// window, a key approval still needs its own passkey ceremony, bound to its code; an ordinary
/// sign-in ceremony made just now does not approve it.
#[tokio::test]
async fn per_action_changes_still_need_their_own_tap_inside_the_window() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    let approval = f
        .auth
        .device_start(
            "cli",
            vec!["status:read".to_owned()],
            TEST_SOURCE,
            NOW + 600,
        )
        .await
        .unwrap();
    let code = str_field(&approval, "user_code").to_owned();
    f.auth
        .fresh_session(&f.session, NOW + 600)
        .await
        .expect("still inside the admin window");
    let login = f.auth.login_start(&f.user, NOW + 600).await.unwrap();
    let proof = f.software.login(&login, ORIGIN, true);
    assert!(matches!(
        f.auth
            .device_approve_finish(
                &f.session,
                &code,
                str_field(&login, "ceremony"),
                proof,
                NOW + 600
            )
            .await,
        Err(Error::Denied)
    ));
    approve_with_passkey(&mut f, &code, NOW + 600)
        .await
        .expect("the approval's own bound ceremony approves it");
}

/// Every browser route that needs the admin window, as `(router, path)`. A closed window must
/// answer 428 on all of them, so the page can offer the quick passkey renewal instead of a
/// dead-end 401 or 403 (#563, #498). A new fresh-session route is added here; the source scan
/// below fails until it is.
///
/// Order matters: the remote router reads the real clock, and its session read pulls this fixture's future-dated
/// deadline back to real time plus one session, which is already over at the fixed test time. Routes that use the
/// fixed test time go first.
const FRESH_ROUTES: &[(&str, &str)] = &[
    ("extension", "/v1/mesh/browser-extension/approve"),
    ("remote", "/remote/hosts/forget"),
];

/// Table-driven proof that no fresh-session route says 401 or 403 for a closed window (#563).
#[tokio::test]
async fn every_fresh_session_route_answers_428_when_the_window_has_closed() {
    use axum::http::StatusCode;
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    // A tap long ago: the browser stays signed in, only the admin window is closed.
    sqlx::query("UPDATE sessions SET fresh=1")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    f.auth.set_test_http_time(NOW);
    let cookie = format!("__Host-infraternal={}", f.session);
    let host = Uuid::new_v4();
    let remote = crate::remote_removal_http::router(
        f.auth.clone(),
        crate::remote_removal::Removal::new(
            f.auth.clone(),
            f.auth.pool.clone(),
            crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
            crate::remote_runtime::RemoteHosts::default(),
            PathBuf::new(),
        ),
    );
    let web = crate::auth::http::router(f.auth.clone());
    let extension = super::extension_profiles::router(f.auth.clone());
    for (router, path) in FRESH_ROUTES {
        let status = if *router == "extension" {
            use tower::ServiceExt;
            extension
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(*path)
                        .header("origin", ORIGIN)
                        .header("content-type", "application/json")
                        .header("cookie", &cookie)
                        .body(axum::body::Body::from(
                            json!({"public_key": "x"}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        } else if *router == "auth" {
            http_post_json_with_cookie(&web, path, json!({"id":"x"}), &cookie)
                .await
                .0
        } else {
            use tower::ServiceExt;
            // The window check runs before the body is decoded.
            let body = json!({"host_id":host});
            remote
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(*path)
                        .header("origin", ORIGIN)
                        .header("content-type", "application/json")
                        .header("cookie", &cookie)
                        .body(axum::body::Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        };
        assert_eq!(
            status,
            StatusCode::PRECONDITION_REQUIRED,
            "{router} {path}: a closed admin window must answer 428"
        );
    }
}

/// A new call of the shared admin-window check must join `FRESH_ROUTES`: the files that call it
/// are listed, so adding one forces whoever adds it to read this test and extend the table.
#[test]
fn admin_window_callers_are_all_known() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.extension().is_none_or(|e| e != "rs")
                || name.contains("test")
                || path.components().any(|c| c.as_os_str() == "socket_tests")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            if text.contains(".require_admin_window(") || text.contains(".fresh_session(") {
                found.push(
                    path.strip_prefix(&src)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    found.sort();
    assert_eq!(
        found,
        [
            "auth/extension_profiles.rs",
            "auth/sessions.rs",
            "remote_removal.rs",
            "remote_removal_http.rs",
            "websocket.rs"
        ],
        "a new caller of the admin-window check: add its route to FRESH_ROUTES and make it \
         answer Error::FreshRequired (HTTP 428)"
    );
}

/// Each transaction or preflight must read the shared policy at its own authority check.
/// Keep names and counts here so replacing just one SQL bind with a literal fails the test.
#[test]
fn every_admin_window_caller_reads_the_shared_policy() {
    #[rustfmt::skip]
    let checks = [
        ("src/action_authority.rs", "verify", "self.admin_window.seconds()", 1),
        ("src/auth/sessions.rs", "require_admin_window", "window.seconds()", 1),
        ("src/auth/sessions.rs", "fresh_session", "require_admin_window(&self.admin_window", 1),
        ("src/remote_removal_http.rs", "body", "require_admin_window(&api.auth.admin_window", 1),
        ("src/remote_removal.rs", "forget_browser", ".fresh_session(", 1),
        ("src/remote_removal.rs", "forget_publish", "self.auth.admin_window.seconds()", 1),
        ("src/remote_removal.rs", "publish", "self.auth.admin_window.seconds()", 1),
        ("src/remote_removal.rs", "reauth_finish", "SET fresh=MAX", 1),
        ("src/websocket.rs", "fresh", ".fresh_session(", 1),
        ("src/websocket.rs", "may_configure", "self.state.auth.admin_window.seconds()", 1),
        ("src/plugins.rs", "persist_setting", "host.admin_window().seconds()", 1),
        ("src/mesh_ssh.rs", "call", "window.seconds()", 1),
        ("../plugins/mesh/src/api.rs", "finish_change_with_review", "window.seconds()", 1),
        ("../plugins/mesh/src/settings.rs", "set_default", "window.seconds()", 2),
        ("../plugins/mesh/src/settings.rs", "set_rotation_interval", "window.seconds()", 2),
        ("../plugins/mesh/src/route_api.rs", "authorize", "window.seconds()", 1),
        ("../plugins/release/src/service.rs", "authority", "admin_window: host.admin_window()", 1),
        ("../plugins/release/src/storage.rs", "is_fresh", "auth.admin_window.seconds()", 1),
        ("src/release_store.rs", "check_write_authority", "authority.admin_window.seconds()", 1),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for (path, name, binding, count) in checks {
        let source = std::fs::read_to_string(root.join(path)).unwrap();
        let declaration = format!("fn {name}(");
        let matches = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .skip_while(|line| !line.contains(&declaration))
            .skip(1)
            .take_while(|line| !line.contains("fn "))
            .filter(|line| line.contains(binding))
            .count();
        assert_eq!(matches, count, "{path} {name} must use {binding}");
    }
}

/// An owner key can read the policy. A write returns the D425 code with no state change.
#[cfg(feature = "remote")]
#[tokio::test]
async fn cli_change_issues_a_bound_link_without_changing_the_window() {
    use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let scope = infraternal_sign_in::ADMIN_WINDOW_SCOPE;
    let approval = f
        .auth
        .device_start("settings-cli", vec![scope.into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    f.auth
        .approve_without_passkey_for_tests(&f.session, str_field(&approval, "user_code"), NOW)
        .await
        .unwrap();
    let key = f
        .auth
        .device_redeem(str_field(&approval, "poll_token"), NOW)
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, format!("Bearer {key}").parse().unwrap());

    let app = router(f.auth.clone());
    let (status, _, body) = http_post_json_with_headers(
        &app,
        "admin-window-cli-read",
        json!({}),
        None,
        headers.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"admin_window_minutes":60}));

    let ask = |minutes| {
        http_post_json_with_headers(
            &app,
            "admin-window-cli-update",
            json!({"admin_window_minutes":minutes}),
            None,
            headers.clone(),
        )
    };
    let result = |request: &str| {
        http_post_json_with_headers(
            &app,
            "admin-window-cli-result",
            json!({"token":request}),
            None,
            headers.clone(),
        )
    };
    let (status, _, body) = ask(1440).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["code"], "approval_needed");
    assert!(
        body["approval_url"]
            .as_str()
            .is_some_and(|url| url.starts_with(&format!("{ORIGIN}/#action-approval=")))
    );
    assert_eq!(f.auth.admin_window.seconds(), 3600);
    let entries: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mesh_audit WHERE action='security.admin-window'")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(entries, 0);
    let request = body["request_id"].as_str().unwrap();
    let (status, _, pending) = result(request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pending["state"], "pending");

    let other = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'different-key',?,?,?,?)")
        .bind(hash(&other)).bind(&f.user).bind(json!([scope]).to_string())
        .bind(NOW).bind(NOW+DAY).bind(NOW+DAY).execute(&f.auth.pool).await.unwrap();
    let mut other_headers = HeaderMap::new();
    other_headers.insert(AUTHORIZATION, format!("Bearer {other}").parse().unwrap());
    let (wrong, _, _) = http_post_json_with_headers(
        &app,
        "admin-window-cli-result",
        json!({"token":request}),
        None,
        other_headers,
    )
    .await;
    assert_eq!(wrong, StatusCode::UNAUTHORIZED);

    f.auth
        .action_approvals
        .refuse(&f.auth, &f.session, request, NOW)
        .await
        .unwrap();
    let (status, _, receipt) = result(request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["state"], "refused");

    let (_, _, asked) = ask(6).await;
    let request = str_field(&asked, "request_id");
    let commands = &f.auth.action_approvals;
    let start = commands
        .approval_start(&f.auth, &f.session, request, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    let (socket, _peer) = tokio::net::UnixStream::pair().unwrap();
    let removal = crate::auth::people_removal::PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        crate::embedded::EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    commands
        .approval_finish(
            &f.auth,
            &removal,
            None,
            #[cfg(all(feature = "ssh", feature = "remote"))]
            None,
            &f.session,
            request,
            str_field(&start, "ceremony"),
            proof,
            NOW,
        )
        .await
        .unwrap();
    let (status, _, receipt) = result(request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["state"], "done");
    assert_eq!(
        receipt["action"],
        infraternal_plugin_api::ADMIN_WINDOW_UPDATE.id
    );
    assert!(receipt["audit_id"].is_i64());
    assert_eq!(f.auth.admin_window.seconds(), 360);
    let restarted = crate::auth::people_command::PeopleCommands::default();
    let durable = restarted
        .result_scoped(
            &f.auth,
            &key,
            request,
            crate::auth::people_command::ReceiptScope::AdminWindow,
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(durable, receipt);

    let (_, _, asked) = ask(8).await;
    let request = str_field(&asked, "request_id");
    f.auth
        .set_test_http_time(asked["expires"].as_i64().unwrap());
    let (_, _, receipt) = result(request).await;
    assert_eq!(receipt["state"], "expired");
    assert_eq!(f.auth.admin_window.seconds(), 360);
}

/// Raise the limit durably, then fail a shorter write after its tap is spent.
#[tokio::test]
async fn a_failed_edit_rolls_back_the_policy_audit_and_tap() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let token = |minutes| {
        tapped_session(
            &f.auth,
            &f.user,
            json!({"kind":"security.admin-window","admin_window_minutes":minutes}),
            NOW,
        )
    };
    let settings =
        |minutes| serde_json::from_value(json!({"admin_window_minutes":minutes})).unwrap();
    let longer = token(1440).await;
    f.auth
        .update_security_settings(&longer, settings(1440), NOW)
        .await
        .unwrap();
    let shorter = token(5).await;
    sqlx::query(
        "CREATE TRIGGER refuse_window_audit BEFORE INSERT ON mesh_audit
        WHEN NEW.action='security.admin-window' BEGIN SELECT RAISE(ABORT,'fixture'); END",
    )
    .execute(&f.auth.pool)
    .await
    .unwrap();
    assert!(
        f.auth
            .update_security_settings(&shorter, settings(5), NOW)
            .await
            .is_err()
    );
    assert_eq!(f.auth.admin_window.seconds(), 86_400);
    let restored = super::super::security_settings::load_admin_window(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(restored.seconds(), 86_400);
    sqlx::query("DROP TRIGGER refuse_window_audit")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    f.auth
        .update_security_settings(&shorter, settings(5), NOW)
        .await
        .unwrap();
    assert_eq!(f.auth.admin_window.seconds(), 300);
}

/// Concurrent changes leave the cached value and audit in SQLite commit order.
#[tokio::test]
async fn concurrent_edits_publish_in_commit_order() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let editor = |minutes| {
        tapped_session(
            &f.auth,
            &f.user,
            json!({"kind":"security.admin-window","admin_window_minutes":minutes}),
            NOW,
        )
    };
    let first = editor(6).await;
    let second = editor(45).await;
    let settings =
        |minutes| serde_json::from_value(json!({"admin_window_minutes":minutes})).unwrap();
    let (one, two) = tokio::join!(
        f.auth.update_security_settings(&first, settings(6), NOW),
        f.auth.update_security_settings(&second, settings(45), NOW),
    );
    one.unwrap();
    two.unwrap();
    let records: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT json_extract(detail_json,'$.previous_minutes'), json_extract(detail_json,'$.admin_window_minutes')
           FROM mesh_audit WHERE action='security.admin-window' ORDER BY id",
    ).fetch_all(&f.auth.pool).await.unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].0, 60);
    assert_eq!(records[0].1, records[1].0);
    assert_eq!(f.auth.admin_window.seconds(), records[1].1 * 60);
}

/// The shared passkey engine binds a promotion proof to one attempt and refuses replay.
#[cfg(feature = "ssh")]
#[tokio::test]
async fn root_promotion_tap_is_bound_to_one_attempt() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    let attempt = Uuid::new_v4();
    let start = f
        .auth
        .start_promotion_approval(&f.session, attempt, NOW)
        .await
        .unwrap();
    let ceremony = str_field(&start, "ceremony");
    let proof = f.software.login(&start, ORIGIN, true);
    assert!(
        f.auth
            .verify_promotion_approval(&f.session, Uuid::new_v4(), ceremony, proof.clone(), NOW,)
            .await
            .is_err()
    );
    let approved = f
        .auth
        .verify_promotion_approval(&f.session, attempt, ceremony, proof.clone(), NOW)
        .await
        .unwrap();
    assert_eq!(approved.attempt(), attempt);
    assert!(
        f.auth
            .verify_promotion_approval(&f.session, attempt, ceremony, proof, NOW)
            .await
            .is_err()
    );
}
