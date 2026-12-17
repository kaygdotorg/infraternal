//! First-anchor answer admission (#897 FA3): an approver's bearer-only `anchor-answer` spends
//! its own source lane, skips the unauthenticated capacity, and never carries a session cookie.
//! A child of `device_code_admission_tests`, whose router and auth fixtures it uses.

use super::*;

/// The test time of the first-anchor admission tests. The session check's `unixepoch()`
/// floor does not overtake it while these tests are in use.
const ANCHOR_NOW: i64 = 1_900_000_000;

/// An approver's `anchor-answer` from `source`, with an optional bearer and session cookie.
async fn anchor_answer(
    app: &Router,
    source: &str,
    bearer: Option<&str>,
    cookie: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/auth/anchor-answer")
        .header("content-type", "application/json")
        .header("x-forwarded-for", source)
        .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 5000))));
    if let Some(bearer) = bearer {
        request = request.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    if let Some(cookie) = cookie {
        request = request.header(
            header::COOKIE,
            format!("__Host-infraternal-session-0-1={cookie}"),
        );
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// An auth store with one person, their live unlocked session `session`, and their key
/// `key` that holds the first-anchor scope.
async fn anchor_auth(session: &str, key: &str) -> Auth {
    let auth = auth().await;
    auth.set_test_http_time(ANCHOR_NOW);
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('owner','owner',1,'unused','owner','Owner')")
        .execute(auth.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'owner','test',?,?,1)")
        .bind(auth::hash(session))
        .bind(ANCHOR_NOW + 30 * 86_400)
        .bind(ANCHOR_NOW)
        .execute(auth.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES (?,'owner','cli',?,?,?,0)")
        .bind(auth::hash(key))
        .bind(format!(r#"["{}"]"#, infraternal_sign_in::DEVICE_APPROVE_SCOPE))
        .bind(ANCHOR_NOW)
        .bind(ANCHOR_NOW + 86_400)
        .execute(auth.pool())
        .await
        .unwrap();
    auth
}

/// `anchor-answer` has its own source budget (#897 FA3), charged before the body is read:
/// [`ANCHOR_ANSWER_PER_MINUTE`] calls per IPv4 address or IPv6 /64, then `429` with
/// `Retry-After`. Spending it leaves the browser and device budgets at that address alone,
/// and a spent browser budget leaves it alone.
#[tokio::test]
async fn anchor_answer_spends_its_source_lane() {
    let app = app().await;
    let body = json!({});
    for source in ["203.0.113.45", "2001:db8:5:1::1"] {
        for attempt in 0..ANCHOR_ANSWER_PER_MINUTE {
            let (status, _) = anchor_answer(&app, source, Some("fixture-key"), None, &body).await;
            assert_ne!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "{source}: answer {attempt} must be admitted"
            );
        }
    }
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/anchor-answer")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.45")
                .header(header::AUTHORIZATION, "Bearer fixture-key")
                .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 5000))))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()[header::RETRY_AFTER], "60");
    // Another host in the same IPv6 /64 shares the spent budget.
    assert_eq!(
        anchor_answer(&app, "2001:db8:5:1::2", Some("fixture-key"), None, &body)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The browser and device budgets at the spent address are untouched.
    for action in ["status", "device-start"] {
        assert_ne!(
            browser(&app, action, "203.0.113.45").await,
            StatusCode::TOO_MANY_REQUESTS,
            "{action}"
        );
    }
    // A spent browser budget leaves the answer budget alone.
    let other = "203.0.113.46";
    for _ in 0..30 {
        browser(&app, "status", other).await;
    }
    assert_eq!(
        browser(&app, "status", other).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_ne!(
        anchor_answer(&app, other, Some("fixture-key"), None, &body)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// A tab's `anchor-start` and `anchor-wait` with a live session ride the session's own
/// budget (#897 FA3), so a spent public budget at the tab's address does not refuse them.
#[tokio::test]
async fn anchor_routes_skip_unauthenticated_capacity() {
    let session = "S".repeat(43);
    let app = app_with_auth(anchor_auth(&session, "fixture-key").await);
    let source = "203.0.113.47";
    for _ in 0..30 {
        assert_eq!(browser(&app, "status", source).await, StatusCode::OK);
    }
    assert_eq!(
        browser(&app, "status", source).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    for action in ["anchor-start", "anchor-wait"] {
        let response = browser_with_cookie(&app, action, source, Some(&session)).await;
        assert_ne!(
            response.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "{action} must use the session's budget"
        );
    }
    // Without the cookie they are public calls, and that budget is spent.
    assert_eq!(
        browser(&app, "anchor-start", source).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// The answer's lane drops `Cookie` before the handler, as the extension redeem lane does
/// (#897 FA3, D501). A bearer sent beside a live session cookie is read as the bearer alone:
/// it reaches the relay, which says it has no keeper here. Without the lane, the handler
/// refuses any answer that carries a cookie. The cookie alone authorises nothing.
#[cfg(feature = "remote")]
#[tokio::test]
async fn anchor_answer_strips_cookie() {
    let session = "S".repeat(43);
    let key = "fixture-anchor-key-never-print";
    let auth = anchor_auth(&session, key).await;
    let body = serde_json::to_value(
        infraternal_sign_in::anchor_request::AnchorAnswer {
            code: "AAAAAAAAAAAAAAAA".to_owned(),
            anchor_record: [0; infraternal_sign_in::anchor_request::ANCHOR_RECORD_BYTES],
            tag: [0; infraternal_sign_in::anchor_request::TAG_BYTES],
        }
        .to_request(),
    )
    .unwrap();
    let app = app_with_auth(auth.clone());
    let source = "203.0.113.48";
    let (status, reply) = anchor_answer(&app, source, Some(key), Some(&session), &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply, json!({"code": "anchor_unavailable"}));
    let (status, _) = anchor_answer(&app, source, None, Some(&session), &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The handler alone, without the runtime's lane, refuses the cookie outright.
    let bare = auth::router(auth);
    let (status, _) = anchor_answer(&bare, source, Some(key), Some(&session), &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
