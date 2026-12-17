//! Approving a waiting device: who sees it, how it is named, and what is recorded (#580).
use super::*;
use crate::auth::{
    device_approval::ApprovalTarget,
    devices::{JoinMachineRequest, spend_inspection},
};

/// One started join: its polling token, its user code and its key fingerprint.
struct Started {
    /// The asking device's private polling token.
    poll: String,
    /// The code its link carries.
    code: String,
    /// The fingerprint of its key.
    fingerprint: String,
    /// The host record it asks for.
    host: Uuid,
}

impl Started {
    /// The identifier the waiting list gives this request.
    fn entry(&self) -> String {
        hash(&self.code)
    }
}

/// Start a join for `name` in `mode` with a fresh key.
async fn join(f: &Fixture, name: &str, mode: &str, execution_uid: Option<u32>) -> Started {
    let fingerprint = format!(
        "SHA256:{}",
        FINGERPRINT_B64.encode(rand::random::<[u8; 32]>())
    );
    let host = Uuid::new_v4();
    let reply = f
        .auth
        .device_join_start(
            name,
            JoinMachineRequest {
                host_id: host,
                hostname: name.into(),
                mode: mode.into(),
                execution_uid,
                key_fingerprint: fingerprint.clone(),
            },
            None,
            TEST_SOURCE,
            NOW,
        )
        .await
        .unwrap();
    Started {
        poll: str_field(&reply, "poll_token").into(),
        code: str_field(&reply, "user_code").into(),
        fingerprint,
        host,
    }
}

/// Start a join for a phone.
async fn phone(f: &Fixture) -> Started {
    join(f, "iphone", "device", None).await
}

/// Every audit record of an approval, oldest first.
async fn audit(auth: &Auth) -> Vec<(String, String, String, Value)> {
    sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT user_id,action,resource,detail_json FROM mesh_audit \
         WHERE action IN ('device.approve','sign_in.approve') ORDER BY id",
    )
    .fetch_all(&auth.pool)
    .await
    .unwrap()
    .into_iter()
    .map(|(user, action, resource, detail)| {
        (
            user,
            action,
            resource,
            serde_json::from_str(&detail).unwrap(),
        )
    })
    .collect()
}

/// How many inspections the request of `code` has spent.
async fn inspections(auth: &Auth, code: &str) -> i64 {
    sqlx::query_scalar("SELECT inspect_attempts FROM approvals WHERE code_hash=?")
        .bind(hash(code))
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// Take away the fixture person's right to approve.
async fn demote(f: &Fixture) {
    sqlx::query("UPDATE users SET owner=0 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
}

/// The list holds only waiting phones, by name and with no match words (Q-U5DEV
/// (b), contracts/join-link.md §10), and reading it spends none of a request's
/// inspections.
#[tokio::test]
async fn a_waiting_phone_is_listed_without_words() {
    let f = fixture().await;
    let waiting = phone(&f).await;
    join(&f, "build-01", "system", Some(0)).await;
    f.auth
        .device_start("cli", vec!["status:read".into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    for _ in 0..7 {
        let list = f.auth.device_waiting(&f.session, NOW + 1).await.unwrap();
        assert_eq!(
            list,
            json!({"devices": [{
                "request": waiting.entry(),
                "name": "iphone",
                "expires_in": 599,
            }]})
        );
    }
    assert_eq!(inspections(&f.auth, &waiting.code).await, 0);

    let account: String =
        sqlx::query_scalar("SELECT COALESCE(NULLIF(display_name,''),name) FROM users WHERE id=?")
            .bind(&f.user)
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    let review = f
        .auth
        .device_inspect(&f.session, waiting.code.as_str(), NOW)
        .await
        .unwrap();
    assert!(review.get("match_words").is_none());
    assert_eq!(review["account"], json!(account));
    assert_eq!(review["mode"], "device");
    // A machine's review carries neither words nor an account.
    let machine = join(&f, "build-02", "user", Some(1000)).await;
    let review = f
        .auth
        .device_inspect(&f.session, machine.code.as_str(), NOW)
        .await
        .unwrap();
    assert!(review.get("match_words").is_none() && review.get("account").is_none());

    // The link and the list spend the same five looks, and a spent request leaves the list.
    for _ in 0..4 {
        f.auth
            .device_inspect(&f.session, ApprovalTarget::Waiting(&waiting.entry()), NOW)
            .await
            .unwrap();
    }
    assert!(
        f.auth
            .device_inspect(&f.session, waiting.code.as_str(), NOW)
            .await
            .is_err()
    );
    assert_eq!(
        f.auth.device_waiting(&f.session, NOW).await.unwrap(),
        json!({"devices": []})
    );

    // Ten minutes after its start a request is gone.
    let late = phone(&f).await;
    let list = f.auth.device_waiting(&f.session, NOW + 599).await.unwrap();
    assert_eq!(list["devices"][0]["request"], json!(late.entry()));
    assert_eq!(
        f.auth.device_waiting(&f.session, NOW + 600).await.unwrap(),
        json!({"devices": []})
    );
}

/// A look is spent only while the request waits: the counting write itself
/// refuses an approved request, whatever an earlier read saw (J1427 P2).
#[tokio::test]
async fn an_approved_request_has_no_look_left_to_spend() {
    let f = fixture().await;
    let waiting = phone(&f).await;
    let mut transaction = f.auth.pool.begin().await.unwrap();
    assert!(
        spend_inspection(&mut transaction, &waiting.entry(), NOW)
            .await
            .unwrap()
            .spent
    );
    transaction.commit().await.unwrap();
    f.auth
        .approve_without_passkey_for_tests(&f.session, &waiting.code, NOW)
        .await
        .unwrap();
    let mut transaction = f.auth.pool.begin().await.unwrap();
    assert!(
        !spend_inspection(&mut transaction, &waiting.entry(), NOW)
            .await
            .unwrap()
            .spent
    );
    transaction.commit().await.unwrap();
    assert_eq!(inspections(&f.auth, &waiting.code).await, 1);
}

/// An entry of the list is approved only by a passkey proof, once, and the
/// approval is recorded with it. A failed proof records nothing.
#[tokio::test]
async fn an_approval_from_the_list_needs_a_passkey_and_is_recorded_once() {
    let mut f = fixture().await;
    let waiting = phone(&f).await;
    let entry = waiting.entry();
    let target = ApprovalTarget::Waiting(&entry);
    f.auth
        .device_inspect(&f.session, target, NOW)
        .await
        .unwrap();

    let start = f
        .auth
        .device_approve_start(&f.session, target, NOW)
        .await
        .unwrap();
    // A passkey proof without user verification is refused.
    let weak = f.software.login(&start, ORIGIN, false);
    assert!(
        f.auth
            .device_approve_finish(&f.session, target, str_field(&start, "ceremony"), weak, NOW)
            .await
            .is_err()
    );
    assert_eq!(audit(&f.auth).await, Vec::new());
    assert!(
        !f.auth
            .device_join_approved(&waiting.poll, NOW)
            .await
            .unwrap()
    );

    let start = f
        .auth
        .device_approve_start(&f.session, target, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    f.auth
        .device_approve_finish(
            &f.session,
            target,
            str_field(&start, "ceremony"),
            proof,
            NOW,
        )
        .await
        .unwrap();
    assert!(
        f.auth
            .device_join_approved(&waiting.poll, NOW)
            .await
            .unwrap()
    );
    let passkey: String = sqlx::query_scalar("SELECT id FROM passkeys WHERE user_id=?")
        .bind(&f.user)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        audit(&f.auth).await,
        vec![(
            f.user.clone(),
            "device.approve".into(),
            waiting.host.to_string(),
            json!({
                "name": "iphone",
                "mode": "device",
                "key_fingerprint": waiting.fingerprint,
                "via": "waiting_list",
                "passkey": passkey,
            }),
        )]
    );

    // The link and the entry are spent: nothing to see, nothing to approve.
    assert_eq!(
        f.auth.device_waiting(&f.session, NOW).await.unwrap(),
        json!({"devices": []})
    );
    for target in [ApprovalTarget::Link(&waiting.code), target] {
        assert!(
            f.auth
                .device_inspect(&f.session, target, NOW)
                .await
                .is_err()
        );
        assert!(
            f.auth
                .device_approve_start(&f.session, target, NOW)
                .await
                .is_err()
        );
    }
    assert!(
        f.auth
            .approve_without_passkey_for_tests(&f.session, &waiting.code, NOW)
            .await
            .is_err()
    );
    assert_eq!(audit(&f.auth).await.len(), 1);
}

/// A machine and a sign-in cannot be approved by their stored digest, as a
/// waiting phone can: their code is still needed. The sign-in's approval by
/// code is recorded. A host without a join link can't be approved even by its
/// code (D498 §7 "Downgrade is closed"); `join_link_tests` covers the link.
#[tokio::test]
async fn a_list_entry_stands_only_for_a_phone() {
    let mut f = fixture().await;
    let machine = join(&f, "build-01", "system", Some(0)).await;
    let sign_in = f
        .auth
        .device_start("cli", vec!["status:read".into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    let sign_in_code = str_field(&sign_in, "user_code").to_owned();
    // Even an inspected request stays out of reach of its digest.
    f.auth
        .device_inspect(&f.session, machine.code.as_str(), NOW)
        .await
        .unwrap();
    for entry in [machine.entry(), hash(&sign_in_code)] {
        let target = ApprovalTarget::Waiting(&entry);
        assert!(
            f.auth
                .device_inspect(&f.session, target, NOW)
                .await
                .is_err()
        );
        assert!(
            f.auth
                .device_approve_start(&f.session, target, NOW)
                .await
                .is_err()
        );
    }
    approve_with_passkey(&mut f, &sign_in_code, NOW)
        .await
        .unwrap();
    assert!(matches!(
        approve_with_passkey(&mut f, &machine.code, NOW).await,
        Err(Error::LinkRequired)
    ));
    let records = audit(&f.auth).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].1, "sign_in.approve");
    assert_eq!(records[0].2, "cli");
    assert_eq!(records[0].3["scopes"], json!(["status:read"]));
    assert_eq!(records[0].3["lifetime_seconds"], 86_400);
    assert_eq!(records[0].3["via"], "link");
}

/// A person who may not approve sees no waiting device, opens no join link and
/// spends none of its looks, and a ceremony they started earlier dies with the
/// right.
#[tokio::test]
async fn only_a_person_who_may_approve_sees_or_approves_a_waiting_device() {
    let mut f = fixture().await;
    assert!(f.auth.device_waiting("signed-out", NOW).await.is_err());
    let waiting = phone(&f).await;
    f.auth
        .device_inspect(&f.session, waiting.code.as_str(), NOW)
        .await
        .unwrap();
    let start = f
        .auth
        .device_approve_start(&f.session, waiting.code.as_str(), NOW)
        .await
        .unwrap();
    demote(&f).await;
    let proof = f.software.login(&start, ORIGIN, true);
    assert!(
        f.auth
            .device_approve_finish(
                &f.session,
                waiting.code.as_str(),
                str_field(&start, "ceremony"),
                proof,
                NOW,
            )
            .await
            .is_err()
    );
    assert!(f.auth.device_waiting(&f.session, NOW).await.is_err());
    assert!(
        f.auth
            .device_inspect(&f.session, waiting.code.as_str(), NOW)
            .await
            .is_err()
    );
    assert!(
        f.auth
            .device_approve_start(&f.session, waiting.code.as_str(), NOW)
            .await
            .is_err()
    );
    assert_eq!(inspections(&f.auth, &waiting.code).await, 1);
    assert_eq!(audit(&f.auth).await, Vec::new());
    assert!(
        !f.auth
            .device_join_approved(&waiting.poll, NOW)
            .await
            .unwrap()
    );
}

/// Over HTTP a body names exactly one request, and the list needs the browser's
/// session and origin.
#[tokio::test]
async fn the_http_routes_take_one_name_and_a_browser_session() {
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let app = router(f.auth.clone());
    let waiting = phone(&f).await;
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let send = |action: &'static str, origin: &'static str, cookie: String, body: Value| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(format!("/auth/{action}"))
                        .header("content-type", "application/json")
                        .header("origin", origin)
                        .header("cookie", cookie)
                        .body(axum::body::Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or_default(),
            )
        }
    };
    let (status, list) = send("device-waiting", ORIGIN, cookie.clone(), json!({})).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(list["devices"][0]["request"], json!(waiting.entry()));
    for (origin, cookie) in [
        ("https://evil.example.test", cookie.clone()),
        (ORIGIN, String::new()),
    ] {
        let (status, _) = send("device-waiting", origin, cookie, json!({})).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    }
    for body in [
        json!({}),
        json!({"code": waiting.code, "request": waiting.entry()}),
    ] {
        let (status, _) = send("device-inspect", ORIGIN, cookie.clone(), body).await;
        assert_ne!(status, axum::http::StatusCode::OK);
    }
    // The entry's identifier is not a code.
    let (status, _) = send(
        "device-inspect",
        ORIGIN,
        cookie.clone(),
        json!({"code": waiting.entry()}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    let (status, review) = send(
        "device-inspect",
        ORIGIN,
        cookie,
        json!({"request": waiting.entry()}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(review["hostname"], "iphone");
}

/// While host connections are locked, a phone's join is refused with its own
/// reason before any passkey tap, and again at the tap if the lock came in
/// between. The request stays waiting, so the same link approves after an
/// unlock (#799). A host is approved only by its join link (D498), whose tap
/// meets the same lock (`join_link_tests`).
#[tokio::test]
async fn a_join_is_refused_while_host_connections_are_locked_and_approves_after() {
    use crate::auth::devices::JoinSigning;
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    let waiting = phone(&f).await;
    // A phone's join can be approved from its link, by code.
    let target = waiting.code.as_str();
    f.auth
        .device_inspect(&f.session, target, NOW)
        .await
        .unwrap();

    // Refused at the start: no ceremony, nothing approved.
    assert!(matches!(
        f.auth
            .device_approve_start_with(&f.session, target, JoinSigning::Locked, NOW)
            .await,
        Err(Error::JoinCaLocked)
    ));
    assert!(
        !f.auth
            .device_join_approved(&waiting.poll, NOW)
            .await
            .unwrap()
    );

    // Locked between the start and the tap: the tap is refused the same way.
    let start = f
        .auth
        .device_approve_start(&f.session, target, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    assert!(matches!(
        f.auth
            .device_approve_finish_with(
                &f.session,
                target,
                str_field(&start, "ceremony"),
                proof,
                crate::auth::devices::ApproveTap {
                    signing: JoinSigning::Locked,
                    own_device: false,
                },
                NOW,
            )
            .await,
        Err(Error::JoinCaLocked)
    ));
    assert!(
        !f.auth
            .device_join_approved(&waiting.poll, NOW)
            .await
            .unwrap()
    );
    assert_eq!(audit(&f.auth).await, Vec::new());

    // Unlocked: the same request approves.
    let start = f
        .auth
        .device_approve_start_with(&f.session, target, JoinSigning::Available, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    f.auth
        .device_approve_finish_with(
            &f.session,
            target,
            str_field(&start, "ceremony"),
            proof,
            crate::auth::devices::ApproveTap {
                signing: JoinSigning::Available,
                own_device: false,
            },
            NOW,
        )
        .await
        .unwrap();
    assert!(
        f.auth
            .device_join_approved(&waiting.poll, NOW)
            .await
            .unwrap()
    );
}

/// `own_device` is only for an owner's host join; a phone join and a CLI sign-in refuse it as
/// invalid without approving the request (#901).
#[tokio::test]
async fn own_device_is_refused_on_phone_and_sign_in_approvals() {
    use crate::auth::devices::JoinSigning;

    let mut f = fixture().await;
    let waiting = phone(&f).await;
    f.auth
        .device_inspect(&f.session, waiting.code.as_str(), NOW)
        .await
        .unwrap();
    let start = f
        .auth
        .device_approve_start(&f.session, waiting.code.as_str(), NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    assert!(matches!(
        f.auth
            .device_approve_finish_with(
                &f.session,
                waiting.code.as_str(),
                str_field(&start, "ceremony"),
                proof,
                crate::auth::devices::ApproveTap {
                    signing: JoinSigning::Available,
                    own_device: true,
                },
                NOW,
            )
            .await,
        Err(Error::Invalid)
    ));
    assert!(
        !f.auth
            .device_join_approved(&waiting.poll, NOW)
            .await
            .unwrap()
    );
    assert_eq!(audit(&f.auth).await, Vec::new());

    let sign_in = f
        .auth
        .device_start("cli", vec!["status:read".into()], TEST_SOURCE, NOW)
        .await
        .unwrap();
    let code = str_field(&sign_in, "user_code").to_owned();
    f.auth
        .device_inspect(&f.session, code.as_str(), NOW)
        .await
        .unwrap();
    let start = f
        .auth
        .device_approve_start(&f.session, code.as_str(), NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    assert!(matches!(
        f.auth
            .device_approve_finish_with(
                &f.session,
                code.as_str(),
                str_field(&start, "ceremony"),
                proof,
                crate::auth::devices::ApproveTap {
                    signing: JoinSigning::Available,
                    own_device: true,
                },
                NOW,
            )
            .await,
        Err(Error::Invalid)
    ));
    assert_eq!(audit(&f.auth).await, Vec::new());
}
