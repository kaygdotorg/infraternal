//! Push notifications against the real auth database and session rules (#770).
//!
//! A recording [`Delivery`] stands in for the push services: it keeps every
//! request and plays back scripted answers, so these tests check what would
//! be sent, to whom, how often, and that the payload opens to nothing secret.
use super::*;
use crate::push::{
    Delivery, Outcome, Push,
    crypto::{decrypt, test_browser_key},
    deliver::{Answer, Posting, Request},
};
use std::{collections::VecDeque, sync::Mutex as StdMutex, time::Duration};

/// Records requests and answers from a script (then `Accepted`).
#[derive(Default)]
struct Recorder {
    requests: StdMutex<Vec<Request>>,
    answers: StdMutex<VecDeque<Answer>>,
}

impl Recorder {
    /// A recorder that answers `answers` in order, then accepts.
    fn answering(answers: &[Answer]) -> Arc<Self> {
        let recorder = Self::default();
        recorder.answers.lock().unwrap().extend(answers);
        Arc::new(recorder)
    }

    /// How many requests reached the push service.
    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    /// Wait until `n` requests arrived, for sends that run in their own task.
    async fn wait_for(&self, n: usize) {
        for _ in 0..200 {
            if self.count() >= n {
                return;
            }
            // sleep: the event's send runs in a spawned task; poll its effect, 2 s at most.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {n} push requests, saw {}", self.count());
    }
}

impl Delivery for Recorder {
    fn post(&self, request: Request) -> Posting<'_> {
        self.requests.lock().unwrap().push(request);
        let answer = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Answer::Accepted);
        Box::pin(async move { answer })
    }
}

/// A test browser: its private key and auth secret, for opening messages.
struct Browser {
    key: openssl::ec::EcKey<openssl::pkey::Private>,
    auth: [u8; 16],
    endpoint: String,
}

impl Browser {
    /// A fresh browser subscribed through the Apple push service name.
    fn new(path: &str) -> (Self, Value) {
        let (key, p256dh) = test_browser_key();
        let auth: [u8; 16] = rand::random();
        let endpoint = format!("https://web.push.apple.com/{path}");
        let body = json!({"endpoint": endpoint, "p256dh": p256dh, "auth": B64.encode(auth)});
        (
            Self {
                key,
                auth,
                endpoint,
            },
            body,
        )
    }

    /// Open a request body the way the browser would.
    fn open(&self, request: &Request) -> Value {
        serde_json::from_slice(&decrypt(&self.key, &self.auth, &request.body)).unwrap()
    }
}

/// The owner fixture with push delivery replaced by `recorder`.
async fn fixture_recording(recorder: Arc<Recorder>) -> Fixture {
    let mut f = fixture().await;
    f.auth.push = Push::with_delivery(f.auth.pool.clone(), ORIGIN, recorder);
    f
}

/// Subscribe `session`'s browser and return it.
async fn subscribe(f: &Fixture, session: &str, path: &str) -> Browser {
    let (browser, body) = Browser::new(path);
    let answer = f
        .auth
        .push_subscribe(session, serde_json::from_value(body).unwrap(), NOW)
        .await
        .unwrap();
    assert_eq!(answer["subscribed"], true);
    browser
}

/// A second signed-in browser session for the same owner.
async fn second_session(f: &Fixture) -> String {
    let token = random();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,?,'phone',?,0,1)")
        .bind(hash(&token))
        .bind(&f.user)
        .bind(NOW + DAY)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    token
}

/// Subscriptions saved for the owner.
async fn subscriptions(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM push_subscriptions")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap()
}

/// A browser subscribes, a second subscribe from the same session replaces
/// the first, and unsubscribe removes it; the defaults are approvals on and
/// finished commands off.
#[tokio::test]
async fn a_browser_subscribes_replaces_and_unsubscribes() {
    let _guard = SERIAL.lock().await;
    let f = fixture_recording(Recorder::answering(&[])).await;
    let status = f.auth.push_status(&f.session, NOW).await.unwrap();
    assert_eq!(status["subscribed"], false);
    assert_eq!(
        status["preferences"],
        json!({"approvals": true, "commands": false})
    );
    let key = status["public_key"].as_str().unwrap().to_owned();
    assert_eq!(B64.decode(&key).unwrap().len(), 65);

    subscribe(&f, &f.session, "first").await;
    // The push service rotated the endpoint: the same session replaces its row.
    let browser = subscribe(&f, &f.session, "second").await;
    assert_eq!(subscriptions(&f).await, 1);
    let endpoint: String = sqlx::query_scalar("SELECT endpoint FROM push_subscriptions")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(endpoint, browser.endpoint);
    let status = f.auth.push_status(&f.session, NOW).await.unwrap();
    assert_eq!(status["subscribed"], true);
    assert_eq!(status["public_key"], key, "one VAPID key per server");

    f.auth.push_unsubscribe(&f.session, NOW).await.unwrap();
    assert_eq!(subscriptions(&f).await, 0);
    assert!(f.auth.push_status("not-a-session", NOW).await.is_err());
}

/// Only the browser push services over HTTPS are stored, so an account cannot
/// point the server at a private address; malformed keys are refused too.
#[tokio::test]
async fn endpoints_outside_the_push_services_and_bad_keys_are_refused() {
    let _guard = SERIAL.lock().await;
    let f = fixture_recording(Recorder::answering(&[])).await;
    let (_, good) = Browser::new("x");
    for endpoint in [
        "http://web.push.apple.com/x",
        "https://10.0.0.1/x",
        "https://[::1]/x",
        "https://example.com/x",
        "https://web.push.apple.com.example.com/x",
        "https://fcm.googleapis.com:8443/x",
        "https://user@fcm.googleapis.com/x",
        "https://push.apple.com/x",
        "https://jmt.google.com/x",
        "https://jmtx1.google.com/x",
        "https://mail.google.com/x",
        // The native-app push API is not a Web Push service.
        "https://api.push.apple.com/3/abc",
        "https://api.sandbox.push.apple.com/3/abc",
        "https://eu.push.apple.com/x",
    ] {
        let mut body = good.clone();
        body["endpoint"] = json!(endpoint);
        let refused = f
            .auth
            .push_subscribe(&f.session, serde_json::from_value(body).unwrap(), NOW)
            .await;
        assert!(matches!(refused, Err(Error::Invalid)), "{endpoint}");
    }
    for (field, value) in [
        ("auth", B64.encode([1_u8; 15])),
        ("p256dh", B64.encode([4_u8; 65])),
    ] {
        let mut body = good.clone();
        body[field] = json!(value);
        let refused = f
            .auth
            .push_subscribe(&f.session, serde_json::from_value(body).unwrap(), NOW)
            .await;
        assert!(matches!(refused, Err(Error::Invalid)), "{field}");
    }
    for endpoint in [
        "https://fcm.googleapis.com/fcm/send/abc",
        "https://jmt17.google.com/fcm/send/abc",
        "https://updates.push.services.mozilla.com/wpush/v2/abc",
        "https://wns2-par02p.notify.windows.com/w/?token=abc",
        "https://web.push.apple.com/abc",
    ] {
        let mut body = good.clone();
        body["endpoint"] = json!(endpoint);
        f.auth
            .push_subscribe(&f.session, serde_json::from_value(body).unwrap(), NOW)
            .await
            .unwrap_or_else(|error| panic!("{endpoint}: {error}"));
    }
    assert_eq!(subscriptions(&f).await, 1);
}

/// Sign-out and person removal delete the subscription through the cascade
/// on the login session; an expired session keeps its row but gets nothing.
#[tokio::test]
async fn signing_out_removing_a_person_and_expiry_stop_notifications() {
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    let phone = second_session(&f).await;
    subscribe(&f, &f.session, "laptop").await;
    subscribe(&f, &phone, "phone").await;
    assert_eq!(subscriptions(&f).await, 2);

    // Signing out deletes the session row; the subscription goes with it.
    f.auth.logout(&f.session).await.unwrap();
    assert_eq!(subscriptions(&f).await, 1);

    // An expired session keeps its row until pruned, but gets nothing.
    sqlx::query("UPDATE sessions SET expires=? WHERE token_hash=?")
        .bind(NOW - 1)
        .bind(hash(&phone))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let outcomes = f.auth.push.send_for_test(&f.user, true, NOW).await;
    assert_eq!(outcomes, Vec::<Outcome>::new());
    assert_eq!(recorder.count(), 0);
    // Person removal through the real removal code: see
    // `removing_a_person_deletes_their_subscription`.
}

/// Removing a person through the real removal path deletes their browser's
/// subscription and leaves the remover's in place.
#[cfg(feature = "remote")]
#[tokio::test]
async fn removing_a_person_deletes_their_subscription() {
    use super::people_tests::{enroll_member, invite_secret};
    use crate::auth::{people::Role, people_removal::PeopleRemoval};
    let _guard = SERIAL.lock().await;
    let f = fixture_recording(Recorder::answering(&[])).await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.invite","username":"asha","role":"member"}),
        NOW,
    )
    .await;
    let invite = serde_json::to_value(
        f.auth
            .create_people_invite(&f.session, "asha", Role::Member, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    let start = f
        .auth
        .people_invite_start(invite_secret(&invite), None, NOW)
        .await
        .unwrap();
    let member = enroll_member(&f.auth, &start).await.unwrap();
    let account = str_field(&start, "user_id").to_owned();
    subscribe(&f, &f.session, "owner").await;
    subscribe(&f, &member, "member").await;
    assert_eq!(subscriptions(&f).await, 2);

    let (socket, _peer) = UnixStream::pair().unwrap();
    let removal = PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"people.remove","id":account}),
        NOW,
    )
    .await;
    removal
        .remove(&f.auth, &f.session, account.clone(), NOW)
        .await
        .unwrap();
    let left: Vec<String> = sqlx::query_scalar("SELECT user_id FROM push_subscriptions")
        .fetch_all(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(left, vec![f.user.clone()]);
}

/// One browser endpoint has one row: when a second account subscribes the
/// same browser, the first account's row for that endpoint is deleted, and
/// that account's other browsers keep theirs (#770 P2-4).
#[tokio::test]
async fn a_browser_endpoint_belongs_to_the_last_account_that_subscribed_it() {
    let _guard = SERIAL.lock().await;
    let f = fixture_recording(Recorder::answering(&[])).await;
    let phone = second_session(&f).await;
    let (_, shared) = Browser::new("shared");
    f.auth
        .push_subscribe(
            &f.session,
            serde_json::from_value(shared.clone()).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    subscribe(&f, &phone, "phone").await;
    // Another account signs in on the same browser without signing out first.
    let other = random();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('other','other',0,'unused','other','Other')")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'other','x',?,0,1)")
        .bind(hash(&other))
        .bind(NOW + DAY)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    f.auth
        .push_subscribe(&other, serde_json::from_value(shared.clone()).unwrap(), NOW)
        .await
        .unwrap();
    let rows: std::collections::BTreeSet<(String, String)> =
        sqlx::query_as("SELECT user_id,endpoint FROM push_subscriptions")
            .fetch_all(&f.auth.pool)
            .await
            .unwrap()
            .into_iter()
            .collect();
    let expected = std::collections::BTreeSet::from([
        (
            "other".to_owned(),
            str_field(&shared, "endpoint").to_owned(),
        ),
        (
            f.user.clone(),
            "https://web.push.apple.com/phone".to_owned(),
        ),
    ]);
    assert_eq!(rows, expected);
    // A refused subscribe (a dead session) deletes nothing.
    assert!(
        f.auth
            .push_subscribe(
                "not-a-session",
                serde_json::from_value(shared).unwrap(),
                NOW
            )
            .await
            .is_err()
    );
    assert_eq!(subscriptions(&f).await, 2);
}

/// A kind the account turned off is never sent, and turning it on takes
/// effect for the next event.
#[tokio::test]
async fn only_the_kinds_the_account_turned_on_are_sent() {
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    subscribe(&f, &f.session, "laptop").await;

    // Defaults: approvals on, finished commands off.
    assert_eq!(
        f.auth.push.send_for_test(&f.user, false, NOW).await,
        Vec::<Outcome>::new()
    );
    assert_eq!(
        f.auth.push.send_for_test(&f.user, true, NOW).await,
        vec![Outcome::Sent { attempts: 1 }]
    );

    let changed = f
        .auth
        .push_preferences_update(
            &f.session,
            serde_json::from_value(json!({"approvals": false})).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        changed["preferences"],
        json!({"approvals": false, "commands": false})
    );
    assert_eq!(
        f.auth.push.send_for_test(&f.user, true, NOW).await,
        Vec::<Outcome>::new()
    );

    f.auth
        .push_preferences_update(
            &f.session,
            serde_json::from_value(json!({"commands": true})).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        f.auth.push.send_for_test(&f.user, false, NOW).await,
        vec![Outcome::Sent { attempts: 1 }]
    );
    assert_eq!(recorder.count(), 2);
    assert!(
        serde_json::from_value::<crate::push::PreferencesUpdate>(json!({"extra": 1})).is_err(),
        "unknown fields are refused"
    );
}

/// The encrypted body holds only a notice word and a random tap id (the
/// service worker owns the titles); push-open resolves the id only for its
/// own account and only until it expires.
#[tokio::test]
async fn the_payload_holds_only_a_notice_word_and_a_tap_id() {
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    let browser = subscribe(&f, &f.session, "laptop").await;
    let secret = "S".repeat(43);
    f.auth
        .push
        .approval_waiting(&f.user, format!("action-approval={secret}"), NOW + 600, NOW);
    recorder.wait_for(1).await;
    let request = recorder.requests.lock().unwrap().remove(0);
    let payload = browser.open(&request);
    let mut keys: Vec<&str> = payload
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["id", "kind"]);
    assert_eq!(payload["kind"], "approval");
    let text = payload.to_string();
    assert!(
        !text.contains(&secret),
        "the link secret never leaves the server in a push"
    );
    assert!(!text.contains(&f.user), "no account id");
    assert_eq!(request.urgency, "high");
    assert!(
        (1..=600).contains(&request.ttl),
        "an approval lives no longer than its link"
    );
    assert!(request.authorization.starts_with("vapid t="));
    assert_eq!(request.url.as_str(), browser.endpoint);

    // The tap id resolves only for the account it was sent to.
    let id = payload["id"].as_str().unwrap();
    let opened = f
        .auth
        .push_open(
            &f.session,
            &super::push_settings::PushOpen { id: id.into() },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        opened,
        json!({"open": "approval", "fragment": format!("action-approval={secret}")})
    );
    let other = random();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('other','other',0,'unused','other','Other')")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,'other','x',?,0,1)")
        .bind(hash(&other))
        .bind(NOW + DAY)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    for (session, id) in [(&other, id), (&f.session, "unknown")] {
        assert!(matches!(
            f.auth
                .push_open(
                    session,
                    &super::push_settings::PushOpen { id: id.into() },
                    NOW
                )
                .await,
            Err(Error::Denied)
        ));
    }
    // After the approval's deadline the id no longer resolves.
    assert!(
        f.auth
            .push_open(
                &f.session,
                &super::push_settings::PushOpen { id: id.into() },
                NOW + 601
            )
            .await
            .is_err()
    );
}

/// Retries stop after three tries, each try is encrypted again, and a 404 or
/// 410 deletes the subscription.
#[tokio::test]
async fn retries_are_bounded_and_a_gone_subscription_is_deleted() {
    let _guard = SERIAL.lock().await;
    let now = Some(Duration::ZERO);
    for (answers, outcome, requests) in [
        (
            vec![Answer::Retry(now), Answer::Accepted],
            Outcome::Sent { attempts: 2 },
            2,
        ),
        (
            vec![
                Answer::Retry(now),
                Answer::Retry(now),
                Answer::Retry(now),
                Answer::Retry(now),
            ],
            Outcome::GaveUp { attempts: 3 },
            3,
        ),
        // A push service asking for a long wait ends the send: the event is old by then.
        (
            vec![Answer::Retry(Some(Duration::from_secs(31)))],
            Outcome::GaveUp { attempts: 1 },
            1,
        ),
        (vec![Answer::Refused], Outcome::Refused, 1),
        (vec![Answer::Gone], Outcome::Gone, 1),
    ] {
        let recorder = Recorder::answering(&answers);
        let f = fixture_recording(recorder.clone()).await;
        subscribe(&f, &f.session, "laptop").await;
        assert_eq!(
            f.auth.push.send_for_test(&f.user, true, NOW).await,
            vec![outcome]
        );
        assert_eq!(recorder.count(), requests, "{outcome:?}");
        let left = subscriptions(&f).await;
        assert_eq!(left, i64::from(outcome != Outcome::Gone), "{outcome:?}");
        // Nothing more happens after the event's task ends: no timer retries later.
        assert_eq!(recorder.count(), requests);
        // Every try is encrypted afresh: no two bodies are the same.
        let bodies: std::collections::HashSet<Vec<u8>> = recorder
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.body.clone())
            .collect();
        assert_eq!(bodies.len(), requests);
    }
}

/// An exit notice notifies once per session, with the status in the notice
/// word, and a retired session notifies nobody.
#[tokio::test]
async fn a_finished_program_notifies_once_and_a_retired_session_does_not() {
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    let browser = subscribe(&f, &f.session, "laptop").await;
    f.auth
        .push_preferences_update(
            &f.session,
            serde_json::from_value(json!({"commands": true})).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    for id in [5_u8, 6] {
        sqlx::query(
            "INSERT INTO terminal_sessions(id,user_id,created_at,last_seen) VALUES(?,?,1,1)",
        )
        .bind([id; 16].as_slice())
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    }
    let exited = |id: u8, retired: bool| {
        serde_json::to_vec(&json!({"type":"terminal.exited","session_id":uuid::Uuid::from_bytes([id; 16]),"status":1,"final_seq":4,"retired":retired})).unwrap()
    };
    for _ in 0..2 {
        crate::terminal_exit::record_on_writer(
            &f.auth,
            &f.auth.pool,
            &f.user,
            &f.session,
            &[5; 16],
            4,
            &exited(5, false),
        )
        .await
        .unwrap();
    }
    crate::terminal_exit::record_on_writer(
        &f.auth,
        &f.auth.pool,
        &f.user,
        &f.session,
        &[6; 16],
        4,
        &exited(6, true),
    )
    .await
    .unwrap();
    recorder.wait_for(1).await;
    // sleep: give a wrong second send (repeat or retired) time to show up.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        recorder.count(),
        1,
        "one notice per exit, none for a retired session"
    );
    let request = recorder.requests.lock().unwrap().remove(0);
    let payload = browser.open(&request);
    // Status 1 still says only "finished": the exit status stays out (D475).
    assert_eq!(payload["kind"], "finished");
    assert_eq!(request.urgency, "normal");
    let opened = f
        .auth
        .push_open(
            &f.session,
            &super::push_settings::PushOpen {
                id: payload["id"].as_str().unwrap().into(),
            },
            // The tap id outlives the event; the real clock wrote it.
            crate::websocket::now_seconds().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        opened,
        json!({"open": "window", "session": uuid::Uuid::from_bytes([5; 16]).to_string()})
    );
}

/// An AI agent's or CLI's approval request reaches the person's phone (D339, D371).
#[cfg(feature = "remote")]
#[tokio::test]
async fn an_approval_request_from_a_scoped_key_notifies_its_person() {
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    let browser = subscribe(&f, &f.session, "phone").await;
    let key = random();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'test-cli','[\"people:write\"]',?,?,?)")
        .bind(hash(&key)).bind(&f.user).bind(NOW).bind(NOW + DAY).bind(NOW + DAY)
        .execute(&f.auth.pool).await.unwrap();
    let challenge = f
        .auth
        .action_approvals
        .start(
            &f.auth,
            &key,
            serde_json::from_value(json!({"kind":"invite","username":"alice","role":"member"}))
                .unwrap(),
            NOW,
        )
        .await
        .unwrap();
    let request_id = str_field(&challenge, "request_id").to_owned();
    recorder.wait_for(1).await;
    let request = recorder.requests.lock().unwrap().remove(0);
    let payload = browser.open(&request);
    assert_eq!(payload["kind"], "approval");
    assert!(!payload.to_string().contains(&request_id));
    let opened = f
        .auth
        .push_open(
            &f.session,
            &super::push_settings::PushOpen {
                id: payload["id"].as_str().unwrap().into(),
            },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(opened["open"], "approval");
    assert!(
        opened["fragment"]
            .as_str()
            .unwrap()
            .ends_with(&format!("={request_id}"))
    );
}

/// Start one phone join (device mode) from `source`, as an unsigned-in phone does.
async fn start_phone_join(f: &Fixture, source: std::net::IpAddr) {
    use crate::auth::devices::JoinMachineRequest;
    let fingerprint = format!(
        "SHA256:{}",
        FINGERPRINT_B64.encode(rand::random::<[u8; 32]>())
    );
    f.auth
        .device_join_start(
            "iphone",
            JoinMachineRequest {
                host_id: Uuid::new_v4(),
                hostname: "iphone".into(),
                mode: "device".into(),
                execution_uid: None,
                key_fingerprint: fingerprint,
            },
            None,
            source,
            NOW,
        )
        .await
        .unwrap();
}

/// Phone joins need no sign-in, so a burst of them must not flood the
/// approvers' lock screens (#770 P1-1): ten joins from two networks give one
/// alert per approver, its tap id opens the Inbox, and a real approval's tap
/// id still resolves afterwards. A new alert goes out once the earlier
/// alert's deadline passed, or when no earlier phone still waits.
#[tokio::test]
async fn a_burst_of_phone_joins_sends_one_alert_per_approver() {
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    let browser = subscribe(&f, &f.session, "phone").await;
    f.auth
        .push
        .approval_waiting(&f.user, "action-approval=real".into(), NOW + 600, NOW);
    recorder.wait_for(1).await;
    let approval = browser.open(&recorder.requests.lock().unwrap().remove(0));

    // Documentation addresses as request data only: nothing is sent to them.
    let sources = [
        std::net::Ipv4Addr::new(198, 51, 100, 7),
        std::net::Ipv4Addr::new(203, 0, 113, 7),
    ];
    for index in 0..10 {
        start_phone_join(&f, sources[index % 2].into()).await;
    }
    recorder.wait_for(1).await;
    // sleep: give a wrong second alert time to show up.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(recorder.count(), 1, "one join alert for the burst");
    let join = browser.open(&recorder.requests.lock().unwrap().remove(0));
    assert_eq!(join["kind"], "device-join");
    let open_at = |id: &Value, at: i64| {
        let id = id.as_str().unwrap().to_owned();
        let auth = &f.auth;
        let session = &f.session;
        async move {
            auth.push_open(session, &super::push_settings::PushOpen { id }, at)
                .await
        }
    };
    let open = |id: &Value| open_at(id, NOW + 1);
    assert_eq!(open(&join["id"]).await.unwrap(), json!({"open": "inbox"}));
    assert_eq!(
        open(&approval["id"]).await.unwrap(),
        json!({"open": "approval", "fragment": "action-approval=real"}),
        "a join burst cannot push out a real approval's tap id"
    );

    // Phones still wait, but the earlier alert's deadline passed: one more alert.
    let later = NOW + 601;
    assert_eq!(
        f.auth
            .push
            .device_waiting_for_test(5, later + 600, later)
            .await,
        vec![Outcome::Sent { attempts: 1 }]
    );
    let second = browser.open(&recorder.requests.lock().unwrap().remove(0));
    assert_ne!(second["id"], join["id"], "a new alert gets a new tap id");
    // That alert is live and an earlier phone still waits: nothing.
    assert_eq!(
        f.auth
            .push
            .device_waiting_for_test(3, later + 700, later + 10)
            .await,
        Vec::<Outcome>::new()
    );
    // The held-back phone waits until `later + 700`, and the alert on screen
    // is the one it was held back behind: its tap id still opens the Inbox
    // after the sending phone's deadline, until the held-back one's (#770).
    assert_eq!(
        open_at(&second["id"], later + 650).await.unwrap(),
        json!({"open": "inbox"})
    );
    assert!(
        open_at(&second["id"], later + 701).await.is_err(),
        "the tap id ends with the latest waiting phone's deadline"
    );
    assert!(
        open_at(&join["id"], later + 1).await.is_err(),
        "a replaced alert's tap id no longer resolves"
    );
    // The earlier phones were handled; only the new one waits: alert again.
    assert_eq!(
        f.auth
            .push
            .device_waiting_for_test(1, later + 800, later + 20)
            .await,
        vec![Outcome::Sent { attempts: 1 }]
    );
}

/// A credential proxy grant waiting for the person's tap notifies under the
/// approvals kind, and the tap id opens its `proxy-grant=` link (#770 P2-3).
#[cfg(feature = "credential-proxy")]
#[tokio::test]
async fn a_credential_proxy_grant_request_notifies_its_person() {
    use infraternal_plugin_secrets::proxy_policy::{Account, GrantScope, RenewalKey};
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    let browser = subscribe(&f, &f.session, "phone").await;
    let key = zeroize::Zeroizing::new(random());
    sqlx::query(
        "INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at)
         VALUES(?,?,'proxy-test','[\"secrets:proxy\"]',?,?,?)",
    )
    .bind(hash(&key))
    .bind(&f.user)
    .bind(NOW)
    .bind(NOW + 60)
    .bind(NOW + 60)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    super::credential_proxy_tests::enroll_proxy_test_nodes(&f.auth.pool, &f.user).await;
    f.auth.proxy_set_role(&key, 102, true, NOW).await.unwrap();
    sqlx::query("UPDATE credential_proxy_nodes SET tls_identity=? WHERE node_id=102")
        .bind("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let request = f
        .auth
        .proxy_grant_start(
            &key,
            GrantScope {
                id: [0; 16],
                proxy_node: 102,
                account: Account {
                    node: 101,
                    uid: 4,
                    name: "ci-bot".into(),
                    node_name: "untrusted label".into(),
                },
                key_name: "release".into(),
                expires_at: None,
                renewal_verifier: RenewalKey::generate().unwrap().verifier(),
                host_approval: None,
                host_decision: None,
                proxy_identity: None,
                device_approval: None,
            },
            NOW,
        )
        .await
        .unwrap();
    let code = str_field(&request, "request").to_owned();
    recorder.wait_for(1).await;
    let request = recorder.requests.lock().unwrap().remove(0);
    let payload = browser.open(&request);
    assert_eq!(payload["kind"], "approval");
    assert!(
        !payload.to_string().contains(&code),
        "no request code in a push"
    );
    assert_eq!(request.urgency, "high");
    let opened = f
        .auth
        .push_open(
            &f.session,
            &super::push_settings::PushOpen {
                id: str_field(&payload, "id").into(),
            },
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        opened,
        json!({"open": "approval", "fragment": format!("proxy-grant={code}")})
    );
}

/// The sender connects only when every address a push service name resolves
/// to is public.
#[test]
fn only_public_addresses_are_dialled() {
    use crate::push::deliver::public_address;
    for refused in [
        "0.0.0.0",
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "192.0.0.8",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "ff02::1",
        "100::1",
        "2001:db8::1",
        "2001::1",
        "2002:a00:1::1",
        "64:ff9b::a00:1",
        // IPv4-compatible (`::127.0.0.1`, `::10.0.0.1`) and the rest of `::/8`.
        "::7f00:1",
        "::a00:1",
        "::808:808",
        "ff::1",
        // IPv4-translated `::ffff:0:0:0/96` (not the mapped form).
        "::ffff:0:7f00:1",
        "::ffff:0:808:808",
        // Deprecated site-local `fec0::/10`.
        "fec0::1",
        "feff::1",
        // Documentation and benchmarking inside `2000::/3`.
        "3fff::1",
        "3fff:fff::1",
        "2001:2::1",
        // Outside `2000::/3` on both sides.
        "1fff:ffff::1",
        "4000::1",
        "e000::1",
    ] {
        assert!(!public_address(refused.parse().unwrap()), "{refused}");
    }
    for allowed in [
        "142.250.1.1",
        "17.188.1.1",
        "2a00:1450:4001::1",
        "2000::1",
        "3fff:ffff::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(public_address(allowed.parse().unwrap()), "{allowed}");
    }
}

/// A push service restarted on the same key file signs its sends with the
/// key browsers already subscribed to.
#[tokio::test]
async fn a_send_after_a_restart_signs_with_the_key_file() {
    let _guard = SERIAL.lock().await;
    let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT")
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    let directory = root.join(format!("vapid-{}", uuid::Uuid::new_v4().simple()));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .unwrap();
    }
    // The first run writes the key file; the "restarted" push service below reads it.
    let first = Push::new(fixture().await.auth.pool.clone(), ORIGIN);
    first.use_key_file(&directory).unwrap();
    let advertised = first.public_key().await.unwrap();

    let recorder = Recorder::answering(&[]);
    let f = fixture_recording(recorder.clone()).await;
    f.auth.push.use_key_file(&directory).unwrap();
    subscribe(&f, &f.session, "laptop").await;
    f.auth
        .push
        .approval_waiting(&f.user, "action-approval=x".into(), NOW + 600, NOW);
    recorder.wait_for(1).await;
    let request = recorder.requests.lock().unwrap().remove(0);
    assert!(
        request
            .authorization
            .ends_with(&format!(", k={advertised}")),
        "the restarted server signs with the key browsers subscribed to"
    );
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The `sub` claim of a recorded request's VAPID token: `vapid t=<header>.<claims>.<sig>, k=…`.
fn vapid_subject(request: &Request) -> String {
    use base64::Engine as _;
    let token = request
        .authorization
        .strip_prefix("vapid t=")
        .and_then(|rest| rest.split(',').next())
        .unwrap();
    let claims = token.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(claims)
            .unwrap(),
    )
    .unwrap();
    claims["sub"].as_str().unwrap().to_owned()
}

/// The VAPID subjects of the recorded requests from index `from` on.
fn subjects(recorder: &Recorder, from: usize) -> Vec<String> {
    recorder.requests.lock().unwrap()[from..]
        .iter()
        .map(vapid_subject)
        .collect()
}

/// The contact address in every push follows a move while the server runs (D478): the start
/// makes it the new address, moving back makes it the old one again, with no restart.
#[tokio::test]
async fn the_push_contact_follows_a_move_without_a_restart() {
    const NEW: &str = "https://new.example.test";
    let _guard = SERIAL.lock().await;
    let recorder = Recorder::answering(&[]);
    let mut f = fixture().await;
    f.auth.push = Push::with_delivery(
        f.auth.pool.clone(),
        crate::push::Subject::Current(f.auth.addresses.clone()),
        recorder.clone(),
    );
    let send = |f: &Fixture, now: i64| {
        f.auth
            .push
            .approval_waiting(&f.user, "action-approval=x".into(), now + 600, now);
    };
    subscribe(&f, &f.session, "before").await;
    send(&f, NOW);
    recorder.wait_for(1).await;
    assert_eq!(subjects(&recorder, 0), [ORIGIN]);

    // Start the move (owner tap bound to the address).
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"server.move.start","address":NEW}),
        NOW,
    )
    .await;
    f.auth.move_start(&f.session, NEW, NOW).await.unwrap();
    // A sign-in of the new address subscribes; its push names the new address.
    let moved = tapped_session(
        &f.auth,
        &f.user,
        json!({"kind":"server.move.end","keep":"old"}),
        NOW + 1,
    )
    .await;
    subscribe(&f, &moved, "after-start").await;
    send(&f, NOW + 1);
    recorder.wait_for(2).await;
    assert_eq!(subjects(&recorder, 1), [NEW]);

    // Move back: the old address is the contact again.
    f.auth
        .move_end(&moved, server_move::Keep::Old, NOW + 2)
        .await
        .unwrap();
    send(&f, NOW + 2);
    recorder.wait_for(3).await;
    let after_end = subjects(&recorder, 2);
    assert!(
        !after_end.is_empty() && after_end.iter().all(|sub| sub == ORIGIN),
        "every push after moving back names the old address: {after_end:?}"
    );
}
