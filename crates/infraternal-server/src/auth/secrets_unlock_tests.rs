//! The QR unlock routes over HTTP: who can call them, what the server records,
//! how a waiting device learns the outcome, and what is audited (#609, D419).

use super::super::secrets_unlock::SecretsUnlock;
use super::*;
use infraternal_plugin_secrets::unlock::{
    AccountDek,
    qr::{QrAnswer, QrApproval, QrApprover, QrNewDevice, QrRequest, QrScan},
    relay::{RelayCaller, RelayError, RelayOutcome},
};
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
        "secrets-unlock-approve-start",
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
            // Starting a tap names the approval it is for as well.
            let mut sent = body.clone();
            if action == "secrets-unlock-approve-start" {
                sent["approval_digest"] = json!("A".repeat(43));
            }
            let (status, _) = send(&b.app, action, &headers, &sent).await;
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

/// One request has one wait; a dropped call frees it for the next, which then
/// holds the request's one wait and receives the outcome.
#[tokio::test]
async fn a_request_has_one_wait() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (service, record, waiting) = open_wait(&b).await;
    // Bounded, so that a second wait that is let in fails the test at once
    // instead of holding it until the request ends.
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        service.wait(&b.f.auth, &b.laptop, &record.request_id),
    )
    .await
    .expect("a second wait is refused at once");
    assert!(
        matches!(
            second,
            Err(Error::SecretsUnlock(RelayError::AlreadyWaiting))
        ),
        "{second:?}"
    );
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    assert_eq!(service.waiting(), 0);

    let next = {
        let (service, auth) = (service.clone(), b.f.auth.clone());
        let (token, id) = (b.laptop.clone(), record.request_id.clone());
        tokio::spawn(async move { service.wait(&auth, &token, &id).await })
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while service.waiting() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the next wait takes the freed slot");
    service
        .refuse(&b.f.auth, &b.phone, &record.request_id, NOW)
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(10), next)
        .await
        .expect("the answer wakes the next wait")
        .unwrap()
        .unwrap();
    assert_eq!(reply, json!({"state":"refused"}));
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

/// What the phone's page seals for `device`'s request with the account key.
fn sealed(b: &Browsers, device: &QrNewDevice, record: &QrRequest, phone_id: &str) -> QrApproval {
    let text = device.qr_text(ORIGIN).unwrap();
    let mut approver = QrApprover::new(&b.f.user, phone_id).unwrap();
    let scan = QrScan::parse(&text, ORIGIN).unwrap();
    let review = approver.review(scan, record, NOW).unwrap();
    approver
        .approve(review, &AccountDek::from_bytes(b.f.dek), NOW)
        .unwrap()
}

/// The session label the server calls `token`'s device.
async fn session_label(auth: &Auth, token: &str) -> String {
    auth.session(token, NOW).await.unwrap().session_incarnation
}

/// The body that starts a ceremony for `approval` of `record`.
fn tap_body(record: &QrRequest, approval: &QrApproval) -> Value {
    json!({"request_id": record.request_id, "approval_digest": approval.digest()})
}

/// Starts the approval ceremony for `approval` of `record` on the phone.
async fn ceremony(b: &Browsers, record: &QrRequest, approval: &QrApproval) -> Value {
    let body = tap_body(record, approval);
    let (status, start) = call(&b.app, "secrets-unlock-approve-start", &b.phone, &body).await;
    assert_eq!(status, 200, "{start}");
    start
}

/// The body that finishes `start` with `proof` and `approval`.
fn finish_body(start: &Value, proof: &Value, approval: &QrApproval) -> Value {
    json!({
        "ceremony": start["ceremony"],
        "proof": proof,
        "approval": approval,
    })
}

/// One passkey tap approves one request once: the new device opens the account
/// key, the approval is audited, and no new sign-in session is made.
#[tokio::test]
async fn a_passkey_tap_approves_once_and_the_new_device_opens_the_key() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (device, record) = started(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let sessions = "SELECT count(*) FROM sessions";
    let before: i64 = sqlx::query_scalar(sessions)
        .fetch_one(&b.f.auth.pool)
        .await
        .unwrap();
    let start = ceremony(&b, &record, &approval).await;
    let proof = b.f.software.login(&start, ORIGIN, true);
    let body = finish_body(&start, &proof, &approval);
    let (status, reply) = call(&b.app, "secrets-unlock-approve-finish", &b.phone, &body).await;
    assert_eq!(status, 200, "{reply}");
    let after: i64 = sqlx::query_scalar(sessions)
        .fetch_one(&b.f.auth.pool)
        .await
        .unwrap();
    assert_eq!(after, before, "an approval signs nobody in");
    // The same ceremony does nothing a second time.
    let (status, _) = call(&b.app, "secrets-unlock-approve-finish", &b.phone, &body).await;
    assert_eq!(status, 401);

    let (_, reply) = call(&b.app, "secrets-unlock-wait", &b.laptop, &named(&record)).await;
    assert_eq!(reply["state"], "approved", "{reply}");
    let answer: QrAnswer = serde_json::from_value(reply["answer"].clone()).unwrap();
    assert_eq!(answer.approver_device_id, phone_id);
    let key = device.open(&answer, NOW).unwrap();
    assert_eq!(key.as_bytes(), &b.f.dek);

    let rows = audit_rows(&b.f.auth).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "secrets.unlock.approve");
    assert_eq!(rows[0].1, record.request_id);
    assert_eq!(rows[0].2["answering_session"], phone_id.as_str());
    assert_eq!(rows[0].2["asking_session"], b.laptop_id.as_str());
}

/// A ceremony serves only the session and the request it was started for, and a
/// wrong use leaves it for the right one.
#[tokio::test]
async fn a_ceremony_serves_only_its_session_and_request() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (device, record) = started(&b).await;
    let (other_device, other_record) = started(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let other_approval = sealed(&b, &other_device, &other_record, &phone_id);
    let start = ceremony(&b, &record, &approval).await;
    let proof = b.f.software.login(&start, ORIGIN, true);
    let tablet = session_for(&b.f.auth, &b.f.user).await;
    let action = "secrets-unlock-approve-finish";
    let (status, _) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&start, &proof, &other_approval),
    )
    .await;
    assert_eq!(status, 401, "another request");
    let (status, _) = call(
        &b.app,
        action,
        &tablet,
        &finish_body(&start, &proof, &approval),
    )
    .await;
    assert_eq!(status, 401, "another session");
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
    let (status, reply) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&start, &proof, &approval),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
}

/// Without a passkey proof nothing is approved: a made-up ceremony, a sign-in
/// ceremony and a proof from an unknown passkey are all refused, and a ceremony
/// that saw a bad proof is spent.
#[tokio::test]
async fn nothing_is_approved_without_the_account_passkey() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (device, record) = started(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let action = "secrets-unlock-approve-finish";

    // A sign-in ceremony is not an approval of anything.
    let sign_in = b.f.auth.login_start(&b.f.user, NOW).await.unwrap();
    let proof = b.f.software.login(&sign_in, ORIGIN, true);
    let (status, _) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&sign_in, &proof, &approval),
    )
    .await;
    assert_eq!(status, 401, "a sign-in ceremony");

    let start = ceremony(&b, &record, &approval).await;
    let mut stranger = Software::new();
    let wrong = stranger.login(&start, ORIGIN, true);
    let (status, _) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&start, &wrong, &approval),
    )
    .await;
    assert_eq!(status, 401, "another passkey");
    let right = b.f.software.login(&start, ORIGIN, true);
    let (status, _) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&start, &right, &approval),
    )
    .await;
    assert_eq!(status, 401, "the ceremony was spent");
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
    let (status, _) = call(&b.app, "secrets-unlock-read", &b.phone, &named(&record)).await;
    assert_eq!(status, 200, "the request is still open");
}

/// Starting again replaces the earlier ceremony of the same request.
#[tokio::test]
async fn a_new_ceremony_replaces_the_old_one() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (device, record) = started(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let first = ceremony(&b, &record, &approval).await;
    let first_proof = b.f.software.login(&first, ORIGIN, true);
    let second = ceremony(&b, &record, &approval).await;
    let action = "secrets-unlock-approve-finish";
    let (status, _) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&first, &first_proof, &approval),
    )
    .await;
    assert_eq!(status, 401);
    let proof = b.f.software.login(&second, ORIGIN, true);
    let (status, reply) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&second, &proof, &approval),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
}

/// No approval starts for a request that is the caller's own, ended, answered or
/// another account's, and none finishes after the request ended.
#[tokio::test]
async fn only_an_open_request_of_another_session_is_approved() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (device, record) = started(&b).await;
    let start_action = "secrets-unlock-approve-start";
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let tap = tap_body(&record, &approval);
    let (status, reply) = call(&b.app, start_action, &b.laptop, &tap).await;
    assert_eq!(
        (status, reply["code"].as_str()),
        (409, Some("secrets_unlock_own"))
    );
    let start = ceremony(&b, &record, &approval).await;
    let proof = b.f.software.login(&start, ORIGIN, true);
    b.f.auth.set_test_http_time(NOW + 61);
    let (status, _) = call(
        &b.app,
        "secrets-unlock-approve-finish",
        &b.phone,
        &finish_body(&start, &proof, &approval),
    )
    .await;
    assert_eq!(status, 404, "ended before the tap came back");
    let (status, _) = call(&b.app, start_action, &b.phone, &tap).await;
    assert_eq!(status, 404);
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());

    b.f.auth.set_test_http_time(NOW);
    let (_, record) = started(&b).await;
    let (status, _) = call(&b.app, "secrets-unlock-refuse", &b.phone, &named(&record)).await;
    assert_eq!(status, 200);
    let tap = tap_body(&record, &approval);
    let (status, reply) = call(&b.app, start_action, &b.phone, &tap).await;
    assert_eq!(
        (status, reply["code"].as_str()),
        (409, Some("secrets_unlock_answered"))
    );
}

/// A phone that was signed out between the two steps approves nothing.
#[tokio::test]
async fn a_signed_out_phone_approves_nothing() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (device, record) = started(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let start = ceremony(&b, &record, &approval).await;
    let proof = b.f.software.login(&start, ORIGIN, true);
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(hash(&b.phone))
        .execute(&b.f.auth.pool)
        .await
        .unwrap();
    let (status, _) = call(
        &b.app,
        "secrets-unlock-approve-finish",
        &b.phone,
        &finish_body(&start, &proof, &approval),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
}

/// An approval that waits for the database writer while the request's 60 s
/// deadline passes gets no answer and no audit row: the checks run on a clock
/// read after the wait, not on the time the call came in (#751).
#[tokio::test]
async fn an_approval_that_waits_past_the_deadline_is_refused_and_not_audited() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (service, device, record) = service_request(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let start = service
        .approve_start(
            &b.f.auth,
            &b.phone,
            &record.request_id,
            &approval.digest(),
            NOW,
        )
        .await
        .unwrap();
    let proof = b.f.software.login(&start, ORIGIN, true);
    // Hold the writer, so the approval has to wait for it after its proof is checked.
    let writer = infraternal_plugin_api::storage::begin_immediate(&b.f.auth.pool)
        .await
        .unwrap();
    let finishing = tokio::spawn({
        let (service, auth, phone) = (service.clone(), b.f.auth.clone(), b.phone.clone());
        let ceremony = ceremony_id(&start).to_owned();
        async move {
            service
                .approve_finish(&auth, &phone, &ceremony, proof, approval, NOW)
                .await
        }
    });
    // Nothing observable marks when the spawned approval reaches the SQLite writer lock,
    // and a longer wait only makes the test slower.
    // sleep: let the spawned approval reach its wait on the held SQLite writer lock.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !finishing.is_finished(),
        "the approval did not wait for the writer"
    );
    b.f.auth.set_test_http_time(NOW + 61);
    drop(writer);
    let result = finishing.await.unwrap();
    assert!(
        matches!(result, Err(Error::SecretsUnlock(RelayError::Unavailable))),
        "{result:?}"
    );
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
}

/// Starts an approval and stops it at its last step before the audit insert:
/// every earlier wait is over, so the time moved there is the one the final
/// checks see. Returns once the approval has stopped.
async fn approval_stopped_before_audit(
    b: &mut Browsers,
) -> (
    SecretsUnlock,
    QrRequest,
    super::super::secrets_unlock::AuditPause,
    tokio::task::JoinHandle<Result<Value>>,
) {
    let (service, device, record) = service_request(b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(b, &device, &record, &phone_id);
    let start = service
        .approve_start(
            &b.f.auth,
            &b.phone,
            &record.request_id,
            &approval.digest(),
            NOW,
        )
        .await
        .unwrap();
    let proof = b.f.software.login(&start, ORIGIN, true);
    let pause = service.pause_approvals_before_audit();
    let finishing = tokio::spawn({
        let (service, auth, phone) = (service.clone(), b.f.auth.clone(), b.phone.clone());
        let ceremony = ceremony_id(&start).to_owned();
        async move {
            service
                .approve_finish(&auth, &phone, &ceremony, proof, approval, NOW)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(10), pause.reached.notified())
        .await
        .expect("the approval reaches its audit insert");
    (service, record, pause, finishing)
}

/// What the asking device would collect for `request` at `now`.
async fn outcome_for_device(
    b: &Browsers,
    service: &SecretsUnlock,
    request: &QrRequest,
    now: i64,
) -> std::result::Result<Option<RelayOutcome>, RelayError> {
    let laptop = b.f.auth.session(&b.laptop, NOW).await.unwrap();
    let caller = RelayCaller {
        account_id: &laptop.user_id,
        session_id: &laptop.session_incarnation,
    };
    service
        .hold_relay()
        .await
        .take(caller, &request.request_id, now)
}

/// The last wait of an approval is the writer's own: after its checks and its
/// session and passkey queries, the clock can still cross the deadline before the
/// audit row is written. The row's time decides: past the deadline, no row stays
/// and the device gets no answer. Without the check on the row's time this
/// approval is audited and answered after its request ended (#751).
#[tokio::test]
async fn an_approval_audited_after_the_deadline_is_rolled_back() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (service, record, pause, finishing) = approval_stopped_before_audit(&mut b).await;
    b.f.auth.set_test_http_time(NOW + 61);
    pause.resume.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(10), finishing)
        .await
        .expect("the approval ends")
        .unwrap();
    assert!(
        matches!(result, Err(Error::SecretsUnlock(RelayError::Unavailable))),
        "{result:?}"
    );
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
    // The device gets no answer: the request ended, and an ended request has none.
    let outcome = outcome_for_device(&b, &service, &record, NOW + 10).await;
    assert!(
        matches!(outcome, Err(RelayError::Unavailable)),
        "{outcome:?}"
    );
}

/// The other side of the same stop: an approval whose row is written inside the
/// deadline is recorded at the time it was answered, and is answered.
#[tokio::test]
async fn an_approval_audited_inside_the_deadline_is_recorded_and_answered() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (service, record, pause, finishing) = approval_stopped_before_audit(&mut b).await;
    b.f.auth.set_test_http_time(NOW + 59);
    pause.resume.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(10), finishing)
        .await
        .expect("the approval ends")
        .unwrap();
    assert!(result.is_ok(), "{result:?}");
    let recorded: Vec<i64> = sqlx::query_scalar(
        "SELECT occurred_at FROM mesh_audit WHERE action='secrets.unlock.approve'",
    )
    .fetch_all(&b.f.auth.pool)
    .await
    .unwrap();
    assert_eq!(recorded, vec![NOW + 59]);
    let outcome = outcome_for_device(&b, &service, &record, NOW + 59).await;
    assert!(
        matches!(outcome, Ok(Some(RelayOutcome::Approved(_)))),
        "{outcome:?}"
    );
}

/// Starts a request on a service of its own, which a test can look into.
async fn service_request(b: &Browsers) -> (SecretsUnlock, QrNewDevice, QrRequest) {
    let service = SecretsUnlock::default();
    let mut device = QrNewDevice::start(&b.f.user, &b.laptop_id, "Firefox", NOW).unwrap();
    let reply = service
        .start(&b.f.auth, &b.laptop, device.message(), SOURCE, NOW)
        .await
        .unwrap();
    let record: QrRequest = serde_json::from_value(reply).unwrap();
    device.accept_record(&record).unwrap();
    (service, device, record)
}

/// The ID of the ceremony in `start`.
fn ceremony_id(start: &Value) -> &str {
    start["ceremony"].as_str().unwrap()
}

/// A finish spends its ceremony whatever the proof: after a proof from another
/// passkey and after the right one, no ceremony stays open for the request.
#[tokio::test]
async fn a_finished_ceremony_is_spent_by_a_bad_proof_and_by_a_good_one() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (service, device, record) = service_request(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let (auth, id, digest) = (&b.f.auth, &record.request_id, approval.digest());

    let start = service
        .approve_start(auth, &b.phone, id, &digest, NOW)
        .await
        .unwrap();
    assert_eq!(service.ceremonies_open().await, 1);
    let mut stranger = Software::new();
    let wrong = stranger.login(&start, ORIGIN, true);
    let refused = service
        .approve_finish(
            auth,
            &b.phone,
            ceremony_id(&start),
            wrong,
            approval.clone(),
            NOW,
        )
        .await;
    assert!(refused.is_err());
    assert_eq!(service.ceremonies_open().await, 0, "a bad proof spends it");

    let start = service
        .approve_start(auth, &b.phone, id, &digest, NOW)
        .await
        .unwrap();
    let proof = b.f.software.login(&start, ORIGIN, true);
    service
        .approve_finish(auth, &b.phone, ceremony_id(&start), proof, approval, NOW)
        .await
        .unwrap();
    assert_eq!(service.ceremonies_open().await, 0, "a good proof spends it");
}

/// A ceremony that a new start replaces leaves the server's pending sign-ins at
/// once, not when it expires.
#[tokio::test]
async fn a_replaced_ceremony_leaves_the_pending_sign_ins() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (service, device, record) = service_request(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let digest = sealed(&b, &device, &record, &phone_id).digest();
    let first = service
        .approve_start(&b.f.auth, &b.phone, &record.request_id, &digest, NOW)
        .await
        .unwrap();
    let second = service
        .approve_start(&b.f.auth, &b.phone, &record.request_id, &digest, NOW)
        .await
        .unwrap();
    let pending = b.f.auth.pending.lock().await;
    assert!(!pending.logins.contains_key(ceremony_id(&first)));
    assert!(pending.logins.contains_key(ceremony_id(&second)));
}

/// A refusal drops the ceremony that was open for the request, the same way.
#[tokio::test]
async fn a_refusal_drops_the_open_ceremony() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (service, device, record) = service_request(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let digest = sealed(&b, &device, &record, &phone_id).digest();
    let start = service
        .approve_start(&b.f.auth, &b.phone, &record.request_id, &digest, NOW)
        .await
        .unwrap();
    service
        .refuse(&b.f.auth, &b.phone, &record.request_id, NOW)
        .await
        .unwrap();
    assert_eq!(service.ceremonies_open().await, 0);
    assert!(
        !b.f.auth
            .pending
            .lock()
            .await
            .logins
            .contains_key(ceremony_id(&start))
    );
}

/// A phone whose login ends after the tap was checked, while the approval waits
/// for the table of requests, approves nothing and leaves no audit row. This is
/// the check in the same transaction as the audit row, not the earlier one.
#[tokio::test]
async fn a_phone_signed_out_during_the_approval_approves_nothing() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (service, device, record) = service_request(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let start = service
        .approve_start(
            &b.f.auth,
            &b.phone,
            &record.request_id,
            &approval.digest(),
            NOW,
        )
        .await
        .unwrap();
    let proof = b.f.software.login(&start, ORIGIN, true);
    // The approval cannot finish while this is held.
    let table = service.hold_relay().await;
    let finishing = {
        let (service, auth) = (service.clone(), b.f.auth.clone());
        let (token, id) = (b.phone.clone(), ceremony_id(&start).to_owned());
        tokio::spawn(async move {
            service
                .approve_finish(&auth, &token, &id, proof, approval, NOW)
                .await
        })
    };
    // Until the tap is checked: the server drops a ceremony when it is spent.
    tokio::time::timeout(Duration::from_secs(10), async {
        while b
            .f
            .auth
            .pending
            .lock()
            .await
            .logins
            .contains_key(ceremony_id(&start))
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the tap is checked");
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(hash(&b.phone))
        .execute(&b.f.auth.pool)
        .await
        .unwrap();
    drop(table);
    let result = tokio::time::timeout(Duration::from_secs(10), finishing)
        .await
        .expect("the approval ends")
        .unwrap();
    assert!(matches!(result, Err(Error::Denied)), "{result:?}");
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
    let tablet = session_for(&b.f.auth, &b.f.user).await;
    let read = service
        .read(&b.f.auth, &tablet, &record.request_id, NOW)
        .await;
    assert!(read.is_ok(), "the request was not answered: {read:?}");
}

/// A refusal is recorded before the request changes: when the audit row cannot
/// be written, the request stays open and the new device is told nothing.
#[tokio::test]
async fn a_refusal_that_cannot_be_recorded_refuses_nothing() {
    let _guard = SERIAL.lock().await;
    let b = browsers().await;
    let (service, _, record) = service_request(&b).await;
    // The audit table cannot take a row.
    sqlx::query("CREATE TRIGGER no_unlock_audit BEFORE INSERT ON mesh_audit BEGIN SELECT RAISE(ABORT,'no'); END")
        .execute(&b.f.auth.pool)
        .await
        .unwrap();
    let phone = session_for(&b.f.auth, &b.f.user).await;
    let refused = service
        .refuse(&b.f.auth, &phone, &record.request_id, NOW)
        .await;
    assert!(refused.is_err(), "{refused:?}");
    sqlx::query("DROP TRIGGER no_unlock_audit")
        .execute(&b.f.auth.pool)
        .await
        .unwrap();
    // Still open: a request that was refused answers a read with "answered".
    let read = service
        .read(&b.f.auth, &phone, &record.request_id, NOW)
        .await;
    assert!(read.is_ok(), "{read:?}");
    assert_eq!(audit_rows(&b.f.auth).await, Vec::new());
}

/// The tap is for one exact approval: another one, even for the same request, is
/// refused and leaves the ceremony for the right one. A malformed digest starts
/// no ceremony.
#[tokio::test]
async fn a_tap_serves_only_the_approval_it_was_started_for() {
    let _guard = SERIAL.lock().await;
    let mut b = browsers().await;
    let (device, record) = started(&b).await;
    let phone_id = session_label(&b.f.auth, &b.phone).await;
    let approval = sealed(&b, &device, &record, &phone_id);
    let other = sealed(&b, &device, &record, &phone_id);
    assert_ne!(approval, other);
    let bad = json!({"request_id": record.request_id, "approval_digest": "short"});
    let (status, _) = call(&b.app, "secrets-unlock-approve-start", &b.phone, &bad).await;
    assert_eq!(status, 400);
    let start = ceremony(&b, &record, &approval).await;
    let proof = b.f.software.login(&start, ORIGIN, true);
    let action = "secrets-unlock-approve-finish";
    let (status, _) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&start, &proof, &other),
    )
    .await;
    assert_eq!(status, 401);
    let (status, reply) = call(
        &b.app,
        action,
        &b.phone,
        &finish_body(&start, &proof, &approval),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
}
