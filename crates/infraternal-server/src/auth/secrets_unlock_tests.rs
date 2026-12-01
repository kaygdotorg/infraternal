//! The QR unlock routes over HTTP: who can call them, what the server records,
//! how a waiting device learns the outcome, and what is audited (#609, D418).

use super::super::secrets_unlock::SecretsUnlock;
use super::*;
use infraternal_plugin_secrets::unlock::qr::{QrNewDevice, QrRequest};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tower::ServiceExt;

/// The address the fixtures' browsers arrive from.
const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));

/// The owner with two signed-in browsers and one router, so that both see the
/// same open requests.
struct Browsers {
    /// The account fixture.
    f: Fixture,
    /// The auth routes as the runtime mounts them.
    app: axum::Router,
    /// Session cookie of the device that shows the code.
    laptop: String,
    /// Session cookie of the phone.
    phone: String,
    /// The laptop's session label, which the server calls its device.
    laptop_id: String,
}

/// A second signed-in session for `user`.
async fn session_for(auth: &Auth, user: &str) -> String {
    let token = random();
    let mut tx = auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &token, user, "phone", NOW, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    token
}

/// The fixture owner signed in twice.
async fn browsers() -> Browsers {
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let laptop = f.session.clone();
    let phone = session_for(&f.auth, &f.user).await;
    let laptop_id = f
        .auth
        .session(&laptop, NOW)
        .await
        .unwrap()
        .session_incarnation;
    let app = crate::runtime::test_auth_admission_router(f.auth.clone());
    Browsers {
        f,
        app,
        laptop,
        phone,
        laptop_id,
    }
}

/// One call of `action` with the given headers; returns the status and the JSON.
async fn send(
    app: &axum::Router,
    action: &str,
    headers: &[(&str, String)],
    body: &Value,
) -> (u16, Value) {
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/auth/{action}"))
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::new(SOURCE, 5000)))
        .extension(crate::runtime::ClientAddress(SOURCE));
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A call from the app's own page with `cookie`.
async fn call(app: &axum::Router, action: &str, cookie: &str, body: &Value) -> (u16, Value) {
    send(
        app,
        action,
        &[
            ("origin", ORIGIN.to_owned()),
            ("cookie", format!("__Host-infraternal={cookie}")),
        ],
        body,
    )
    .await
}

/// A new device's request, started through the route.
async fn started(b: &Browsers) -> (QrNewDevice, QrRequest) {
    let mut device = QrNewDevice::start(&b.f.user, &b.laptop_id, "Firefox on Linux", NOW).unwrap();
    let body = serde_json::to_value(device.message()).unwrap();
    let (status, reply) = call(&b.app, "secrets-unlock-start", &b.laptop, &body).await;
    assert_eq!(status, 200, "{reply}");
    let record: QrRequest = serde_json::from_value(reply).unwrap();
    device.accept_record(&record).unwrap();
    (device, record)
}

/// The body that names `record`'s request.
fn named(record: &QrRequest) -> Value {
    json!({"request_id": record.request_id})
}

/// The audit rows of unlock answers: action, resource and detail.
async fn audit_rows(auth: &Auth) -> Vec<(String, String, Value)> {
    sqlx::query_as::<_, (String, String, String)>(
        "SELECT action,resource,detail_json FROM mesh_audit \
         WHERE action LIKE 'secrets.unlock.%' ORDER BY id",
    )
    .fetch_all(&auth.pool)
    .await
    .unwrap()
    .into_iter()
    .map(|(action, resource, detail)| (action, resource, serde_json::from_str(&detail).unwrap()))
    .collect()
}

/// The server takes the account, session, address and times from itself.
#[tokio::test]
async fn a_request_is_recorded_from_the_session_and_the_address() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (_, record) = started(&b).await;
    assert_eq!(record.account_id, b.f.user);
    assert_eq!(record.device_id, b.laptop_id);
    assert_eq!(record.source_address, "192.0.2.77");
    assert_eq!((record.created_at, record.expires_at), (NOW, NOW + 60));
    let (status, reply) = call(&b.app, "secrets-unlock-read", &b.phone, &named(&record)).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(serde_json::from_value::<QrRequest>(reply).unwrap(), record);
}

/// A body cannot say who is asking, and unknown fields are refused.
#[tokio::test]
async fn a_body_cannot_name_the_account_or_session() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let device = QrNewDevice::start(&b.f.user, &b.laptop_id, "Firefox", NOW).unwrap();
    for field in ["account_id", "device_id", "source_address", "expires_at"] {
        let mut body = serde_json::to_value(device.message()).unwrap();
        body[field] = json!("someone-else");
        let (status, _) = call(&b.app, "secrets-unlock-start", &b.laptop, &body).await;
        assert_eq!(status, 400, "{field}");
    }
}

/// Only the app's own page with a live signed-in session reaches the routes: no
/// cookie, a bearer key, another origin or an ended session are refused.
#[tokio::test]
async fn only_a_signed_in_browser_reaches_the_routes() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (_, record) = started(&b).await;
    let body = named(&record);
    let cookie = format!("__Host-infraternal={}", b.phone);
    let ended = session_for(&b.f.auth, &b.f.user).await;
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(hash(&ended))
        .execute(&b.f.auth.pool)
        .await
        .unwrap();
    for action in [
        "secrets-unlock-read",
        "secrets-unlock-refuse",
        "secrets-unlock-wait",
    ] {
        for (label, headers) in [
            ("no cookie", vec![("origin", ORIGIN.to_owned())]),
            (
                "bearer key",
                vec![
                    ("origin", ORIGIN.to_owned()),
                    ("authorization", format!("Bearer {}", b.phone)),
                ],
            ),
            ("no origin", vec![("cookie", cookie.clone())]),
            (
                "other origin",
                vec![
                    ("origin", "https://other.example".to_owned()),
                    ("cookie", cookie.clone()),
                ],
            ),
            (
                "ended session",
                vec![
                    ("origin", ORIGIN.to_owned()),
                    ("cookie", format!("__Host-infraternal={ended}")),
                ],
            ),
        ] {
            let (status, _) = send(&b.app, action, &headers, &body).await;
            assert_eq!(status, 401, "{action}: {label}");
        }
    }
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
}

/// Another account gets the answer it would get for a request that never was.
#[tokio::test]
async fn another_account_sees_no_request() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (_, record) = started(&b).await;
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('other','other',0,'unused','other','Other')")
        .execute(&b.f.auth.pool)
        .await
        .unwrap();
    let stranger = session_for(&b.f.auth, "other").await;
    let unknown = json!({"request_id": "A".repeat(43)});
    for body in [named(&record), unknown] {
        for action in ["secrets-unlock-read", "secrets-unlock-refuse"] {
            let (status, reply) = call(&b.app, action, &stranger, &body).await;
            assert_eq!(status, 404, "{action}");
            assert_eq!(reply["code"], "secrets_unlock_gone");
        }
        let (status, reply) = call(&b.app, "secrets-unlock-wait", &stranger, &body).await;
        assert_eq!((status, reply), (200, json!({"state":"ended"})));
    }
    // The owner's request is untouched.
    let (status, _) = call(&b.app, "secrets-unlock-read", &b.phone, &named(&record)).await;
    assert_eq!(status, 200);
}

/// The device that asked cannot read its request the way a phone does.
#[tokio::test]
async fn the_asking_device_cannot_read_its_own_request() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (_, record) = started(&b).await;
    let (status, reply) = call(&b.app, "secrets-unlock-read", &b.laptop, &named(&record)).await;
    assert_eq!(
        (status, reply["code"].as_str()),
        (409, Some("secrets_unlock_own"))
    );
}

/// The phone's refusal reaches the new device once and is audited.
#[tokio::test]
async fn a_refusal_reaches_the_new_device_and_is_audited() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (_, record) = started(&b).await;
    let (status, _) = call(&b.app, "secrets-unlock-refuse", &b.phone, &named(&record)).await;
    assert_eq!(status, 200);
    let (status, reply) = call(&b.app, "secrets-unlock-wait", &b.laptop, &named(&record)).await;
    assert_eq!((status, reply), (200, json!({"state":"refused"})));
    let (_, reply) = call(&b.app, "secrets-unlock-wait", &b.laptop, &named(&record)).await;
    assert_eq!(reply, json!({"state":"ended"}));
    let rows = audit_rows(&b.f.auth).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "secrets.unlock.refuse");
    assert_eq!(rows[0].1, record.request_id);
    assert_eq!(rows[0].2["asking_session"], b.laptop_id.as_str());
    assert_eq!(rows[0].2["asking_address"], "192.0.2.77");
    assert_ne!(rows[0].2["answering_session"], b.laptop_id.as_str());
}

/// A cancel by the asking device ends the request without an audit row.
#[tokio::test]
async fn a_cancel_ends_the_request() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (_, record) = started(&b).await;
    let (status, _) = call(&b.app, "secrets-unlock-refuse", &b.laptop, &named(&record)).await;
    assert_eq!(status, 200);
    let (status, _) = call(&b.app, "secrets-unlock-read", &b.phone, &named(&record)).await;
    assert_eq!(status, 404);
    let (_, reply) = call(&b.app, "secrets-unlock-wait", &b.laptop, &named(&record)).await;
    assert_eq!(reply, json!({"state":"ended"}));
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
}

/// A request past its minute is gone for both sides.
#[tokio::test]
async fn a_request_ends_after_a_minute() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (_, record) = started(&b).await;
    b.f.auth.set_test_http_time(NOW + 61);
    let (status, _) = call(&b.app, "secrets-unlock-read", &b.phone, &named(&record)).await;
    assert_eq!(status, 404);
    let (_, reply) = call(&b.app, "secrets-unlock-wait", &b.laptop, &named(&record)).await;
    assert_eq!(reply, json!({"state":"ended"}));
}

/// Three open requests per account; the fourth is told to come back later.
#[tokio::test]
async fn open_requests_are_limited() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    for _ in 0..3 {
        started(&b).await;
    }
    let device = QrNewDevice::start(&b.f.user, &b.laptop_id, "Firefox", NOW).unwrap();
    let body = serde_json::to_value(device.message()).unwrap();
    let (status, _) = call(&b.app, "secrets-unlock-start", &b.laptop, &body).await;
    assert_eq!(status, 429);
}

/// Runs the service itself, to hold a wait open while another call happens.
async fn open_wait(
    b: &Browsers,
) -> (
    SecretsUnlock,
    QrRequest,
    tokio::task::JoinHandle<Result<Value>>,
) {
    let service = SecretsUnlock::default();
    let device = QrNewDevice::start(&b.f.user, &b.laptop_id, "Firefox", NOW).unwrap();
    let reply = service
        .start(&b.f.auth, &b.laptop, device.message(), SOURCE, NOW)
        .await
        .unwrap();
    let record: QrRequest = serde_json::from_value(reply).unwrap();
    let waiting = {
        let (service, auth) = (service.clone(), b.f.auth.clone());
        let (token, id) = (b.laptop.clone(), record.request_id.clone());
        tokio::spawn(async move { service.wait(&auth, &token, &id).await })
    };
    // Until the call is held; bounded so that a broken wait fails the test.
    tokio::time::timeout(Duration::from_secs(10), async {
        while service.waiting() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the wait is held");
    assert!(!waiting.is_finished());
    (service, record, waiting)
}

/// A held call returns as soon as the answer comes, and frees the request.
#[tokio::test]
async fn a_held_wait_returns_when_the_answer_comes() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (service, record, waiting) = open_wait(&b).await;
    service
        .refuse(&b.f.auth, &b.phone, &record.request_id, NOW)
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the answer wakes the wait")
        .unwrap()
        .unwrap();
    assert_eq!(reply, json!({"state":"refused"}));
    assert_eq!(service.waiting(), 0);
}

/// One request has one wait; a dropped call frees it for the next.
#[tokio::test]
async fn a_request_has_one_wait() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (service, record, waiting) = open_wait(&b).await;
    let second = service.wait(&b.f.auth, &b.laptop, &record.request_id).await;
    assert!(matches!(second, Err(Error::SecretsUnlock(_))), "{second:?}");
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    assert_eq!(service.waiting(), 0);
}

/// A login that ends while its call is held receives nothing.
#[tokio::test]
async fn a_session_that_ended_while_waiting_receives_nothing() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (service, record, waiting) = open_wait(&b).await;
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(hash(&b.laptop))
        .execute(&b.f.auth.pool)
        .await
        .unwrap();
    service
        .refuse(&b.f.auth, &b.phone, &record.request_id, NOW)
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the answer wakes the wait")
        .unwrap();
    assert!(matches!(reply, Err(Error::Denied)), "{reply:?}");
}
