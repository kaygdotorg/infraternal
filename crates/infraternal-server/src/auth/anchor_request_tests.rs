//! First-anchor relay tests (#897 FA3, `docs/design/first-anchor-fa3-fa5.md` §Tests).
//!
//! Every test runs on an in-memory database with the test clock installed, so expiries are
//! exact. Most call the relay through [`Auth`]. The ones about the HTTP layer (cookies, origins,
//! body size, unknown fields, the `503`) go through the auth router. Nothing here asserts
//! wall-clock speed: the ignored `wait_wake_latency_report` reports the wake latency.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::super::{Auth, Error, hash, join_keys::KeeperSlot, router};
use super::{
    ANSWERS_PER_MINUTE, AnchorRelays, Look, MAX_PER_PERSON, MAX_REQUESTS, STARTS_PER_MINUTE, WAIT,
    check_record_shape, code_hash,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use infraternal_roster::{
    AccountId, CompositeKey, DeploymentId, Digest, GenesisBuilder, InstallMode, InstallationId,
    LocalAdminKey, MachineKind, MachineRecord, Operation, Pin, Role, RoleKey, keeper::Keeper,
    propose, prove_possession,
};
use infraternal_sign_in::{
    DEVICE_APPROVE_SCOPE,
    anchor_request::{
        ANCHOR_RECORD_BYTES, AnchorAnswer, AnchorAnswerRequest, AnchorRefusal, AnchorWait,
        LIFETIME_SECONDS, TAG_BYTES,
    },
};
use serde_json::{Value, json};
use sqlx::sqlite::SqlitePoolOptions;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tower::ServiceExt;

/// The fixed test time. It is far enough ahead that the session check's `unixepoch()` floor
/// does not overtake it while these tests are in use.
const NOW: i64 = 1_900_000_000;
/// The test server's public origin.
const ORIGIN: &str = "https://auth.example.test";
/// How many changes the fixture keeper orders after genesis.
const GENERATIONS: u64 = 6;
/// Person one's key with the anchor scope.
const KEY_ONE: &str = "fixture-anchor-key-one-never-print";
/// Person one's key without the anchor scope.
const KEY_ONE_READ: &str = "fixture-read-key-one-never-print";
/// Person one's revoked key with the anchor scope.
const KEY_ONE_REVOKED: &str = "fixture-revoked-key-one-never-print";
/// Person two's key with the anchor scope.
const KEY_TWO: &str = "fixture-anchor-key-two-never-print";
/// A code of the right shape that the server never issued.
const UNKNOWN_CODE: &str = "AAAAAAAAAAAAAAAA";
/// The tag every fixture answer carries. It is distinctive, so a log search can find it.
const TAG: [u8; TAG_BYTES] = [0x5A; TAG_BYTES];

/// A session cookie value for `name`, in the 43-character shape the cookie parser accepts.
fn token(name: &str) -> String {
    format!("{name:_<43}")
}

/// A keeper's view as the tests need it, and the auth store that reads it.
struct Fixture {
    /// The auth store, with the keeper attached.
    auth: Auth,
    /// The keeper's deployment.
    deployment: DeploymentId,
    /// The head digest at each generation, the genesis digest first.
    heads: Vec<Digest>,
    /// Keeps the keeper's directory alive for the test.
    _storage: infraternal_test_support::SocketTempDir,
}

impl Fixture {
    /// The record an honest approver at `generation` sends.
    fn record_at(&self, generation: u64) -> [u8; ANCHOR_RECORD_BYTES] {
        let at = usize::try_from(generation).unwrap();
        record(self.deployment, generation, self.heads[at], self.heads[0])
    }

    /// The answer body for `code` with `record` and the fixture tag.
    fn answer(code: &str, record: [u8; ANCHOR_RECORD_BYTES]) -> AnchorAnswerRequest {
        AnchorAnswer {
            code: code.to_owned(),
            anchor_record: record,
            tag: TAG,
        }
        .to_request()
    }

    /// An honest answer at the keeper's head for `code`.
    fn head_answer(&self, code: &str) -> AnchorAnswerRequest {
        Self::answer(code, self.record_at(self.head()))
    }

    /// The keeper's head generation.
    fn head(&self) -> u64 {
        u64::try_from(self.heads.len() - 1).unwrap()
    }

    /// Move the test clock to `now`.
    fn at(&self, now: i64) {
        self.auth.set_test_http_time(now);
    }
}

/// Build `IAR1 ‖ pin ‖ genesis_digest` with a zero `state_digest`.
fn record(
    deployment: DeploymentId,
    generation: u64,
    head: Digest,
    genesis: Digest,
) -> [u8; ANCHOR_RECORD_BYTES] {
    let pin = Pin {
        deployment,
        generation,
        head,
        state_digest: Digest([0; 64]),
    };
    let mut bytes = [0u8; ANCHOR_RECORD_BYTES];
    bytes[..4].copy_from_slice(b"IAR1");
    bytes[4..4 + Pin::BYTES].copy_from_slice(&pin.to_bytes());
    bytes[4 + Pin::BYTES..].copy_from_slice(&genesis.0);
    bytes
}

/// Add a live 30-day session named `name` for `user`.
async fn add_session(auth: &Auth, name: &str, user: &str) {
    sqlx::query(
        "INSERT INTO sessions(token_hash,user_id,device,expires,fresh) VALUES (?,?,'browser',?,?)",
    )
    .bind(hash(&token(name)))
    .bind(user)
    .bind(NOW + 30 * 86_400)
    .bind(NOW)
    .execute(&auth.pool)
    .await
    .unwrap();
}

/// An auth store with people one and two, their sessions (one has four), and their keys.
async fn auth_store() -> Auth {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let auth = Auth::new(pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();
    auth.set_test_http_time(NOW);
    for (user, owner) in [("one", 1), ("two", 0)] {
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,?,?,'unused',?,?)")
            .bind(user).bind(user).bind(owner).bind(user).bind(user).execute(&pool).await.unwrap();
    }
    for (session, user) in [
        ("one", "one"),
        ("one-b", "one"),
        ("one-c", "one"),
        ("one-d", "one"),
        ("two", "two"),
    ] {
        add_session(&auth, session, user).await;
    }
    let anchor = format!(r#"["status:read","{DEVICE_APPROVE_SCOPE}"]"#);
    for (key, user, scopes, dead) in [
        (KEY_ONE, "one", anchor.as_str(), 0),
        (KEY_ONE_READ, "one", r#"["status:read"]"#, 0),
        (KEY_ONE_REVOKED, "one", anchor.as_str(), 1),
        (KEY_TWO, "two", anchor.as_str(), 0),
    ] {
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'fixture-cli',?,?,?,?)")
            .bind(hash(key)).bind(user).bind(scopes).bind(NOW).bind(NOW + 86_400).bind(dead)
            .execute(&pool).await.unwrap();
    }
    auth
}

/// A clock with no trusted wall time: ordering reads only monotonic time.
struct NoWall;

impl infraternal_roster::keeper::TrustedClock for NoWall {
    fn now(&self) -> Option<u64> {
        None
    }
}

/// An auth store with a keeper that ordered `generations` changes after genesis.
async fn fixture_with(generations: u64) -> Fixture {
    let mut auth = auth_store().await;
    let deployment = DeploymentId([31; 32]);
    let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let role = RoleKey::generate().unwrap();
    let builder = GenesisBuilder::new(deployment)
        .admin(admin.record())
        .delegation(role.delegation(Role::Keeper, 0));
    let pin = builder.pin().unwrap();
    let genesis = builder.sign(&[&admin], &role).unwrap().to_bytes();
    let storage = infraternal_test_support::SocketTempDir::new("anchor").unwrap();
    let dir = storage.path().join("keeper");
    let mut heads = Vec::new();
    {
        let mut keeper = Keeper::create(&dir, &genesis, &pin, role).unwrap();
        heads.push(keeper.head_at(0).unwrap().unwrap());
        for n in 0..generations {
            let secret = infraternal_sig::SecretKey::generate().unwrap();
            let op = Operation::AddMachine(MachineRecord {
                installation_id: InstallationId([u8::try_from(n + 1).unwrap(); 16]),
                owner: admin.record().account_id,
                identity_key: CompositeKey::from_public(secret.public_key()),
                wireguard_key: None,
                kind: MachineKind::Host,
                mode: InstallMode::System,
                execution_uid: None,
                mesh_v4: None,
                mesh_v6: None,
                tags: Vec::new(),
            });
            let proof = prove_possession(&deployment, &op, &secret).unwrap();
            let proposal = propose(&keeper.view(), op, &admin, Some(proof)).unwrap();
            keeper.order(&proposal.to_bytes(), &NoWall).unwrap();
            heads.push(keeper.head().digest);
        }
    }
    auth.join_keeper = KeeperSlot::opened(dir).await;
    assert!(auth.join_keeper.get().is_some());
    Fixture {
        auth,
        deployment,
        heads,
        _storage: storage,
    }
}

/// The usual fixture: a keeper at generation [`GENERATIONS`].
async fn fixture() -> Fixture {
    fixture_with(GENERATIONS).await
}

/// The relay refusal inside `result`, if it is one. It takes the result by value so call
/// sites can pass a call straight in.
fn refusal<T>(result: super::super::Result<T>) -> Option<AnchorRefusal> {
    match result.err()? {
        Error::Anchor(refusal) => Some(refusal),
        _ => None,
    }
}

/// Start a request as session `session` at the test clock's time, and return its code.
async fn start(auth: &Auth, session: &str) -> String {
    let now = super::super::http::current_time(auth).unwrap();
    let reply = auth.anchor_start(&token(session), now).await.unwrap();
    assert_eq!(reply.expires_in, LIFETIME_SECONDS);
    assert_eq!(reply.code.len(), 16);
    reply.code
}

/// Look at a request once, without holding.
async fn look(auth: &Auth, session: &str, code: &str) -> super::super::Result<AnchorWait> {
    auth.anchor_wait(&token(session), code, None).await
}

/// The wait reply that carries `record` and the fixture tag.
fn answered(record: [u8; ANCHOR_RECORD_BYTES]) -> AnchorWait {
    AnchorWait::Answered {
        anchor_record: URL_SAFE_NO_PAD.encode(record),
        tag: URL_SAFE_NO_PAD.encode(TAG),
    }
}

/// One HTTP request to the auth router.
struct Call<'a> {
    /// The route, such as `/auth/anchor-start`.
    path: &'a str,
    /// The `Origin` header, if any.
    origin: Option<&'a str>,
    /// The session whose cookie is sent, if any.
    session: Option<&'a str>,
    /// The bearer key, if any.
    bearer: Option<&'a str>,
    /// The raw body.
    body: String,
}

impl Call<'_> {
    /// Send it and return the status and the JSON body (`null` when there is none).
    async fn send(self, auth: &Auth) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri(self.path)
            .header("Content-Type", "application/json");
        if let Some(origin) = self.origin {
            request = request.header("Origin", origin);
        }
        if let Some(session) = self.session {
            request = request.header(
                "Cookie",
                format!("__Host-infraternal-session-0-1={}", token(session)),
            );
        }
        if let Some(bearer) = self.bearer {
            request = request.header("Authorization", format!("Bearer {bearer}"));
        }
        let response = router(auth.clone())
            .oneshot(request.body(Body::from(self.body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

/// A browser call on the primary origin with `session`'s cookie.
fn browser<'a>(path: &'a str, session: &'a str, body: &Value) -> Call<'a> {
    Call {
        path,
        origin: Some(ORIGIN),
        session: Some(session),
        bearer: None,
        body: body.to_string(),
    }
}

/// An approver's call with `bearer` and no cookie or origin, as the command line sends it.
fn approver<'a>(bearer: &'a str, body: &AnchorAnswerRequest) -> Call<'a> {
    Call {
        path: "/auth/anchor-answer",
        origin: None,
        session: None,
        bearer: Some(bearer),
        body: serde_json::to_string(body).unwrap(),
    }
}

/// A body padded with trailing spaces to exactly `to` bytes. JSON ignores the spaces.
fn padded(body: &str, to: usize) -> String {
    format!("{body}{}", " ".repeat(to - body.len()))
}

/// Starting needs a live session: without one nothing opens; with one the reply is the code
/// and its 600 s life.
#[tokio::test]
async fn start_needs_session() {
    let f = fixture().await;
    assert!(matches!(
        f.auth.anchor_start(&token("nobody"), NOW).await,
        Err(Error::Denied)
    ));
    let (status, _) = Call {
        path: "/auth/anchor-start",
        origin: Some(ORIGIN),
        session: None,
        bearer: None,
        body: "{}".to_owned(),
    }
    .send(&f.auth)
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(f.auth.anchor_requests_open(), 0);
    let (status, body) = browser("/auth/anchor-start", "one", &json!({}))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["expires_in"], 600);
    assert_eq!(body["code"].as_str().unwrap().len(), 16);
    assert_eq!(f.auth.anchor_requests_open(), 1);
}

/// The web never answers (D501): a cookie alone is `401`, and so is a cookie beside a valid
/// bearer. The request stays unanswered.
#[tokio::test]
async fn answer_refuses_cookie_session() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let body = serde_json::to_string(&f.head_answer(&code)).unwrap();
    for bearer in [None, Some(KEY_ONE)] {
        let (status, _) = Call {
            path: "/auth/anchor-answer",
            origin: Some(ORIGIN),
            session: Some("one"),
            bearer,
            body: body.clone(),
        }
        .send(&f.auth)
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{bearer:?}");
    }
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        AnchorWait::Pending {}
    );
}

/// A live key without `device:approve` is `403 anchor_scope`; a revoked or unknown key is `401`.
#[tokio::test]
async fn answer_needs_scope() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let answer = f.head_answer(&code);
    assert_eq!(
        refusal(f.auth.anchor_answer(KEY_ONE_READ, &answer).await),
        Some(AnchorRefusal::Scope)
    );
    let (status, body) = approver(KEY_ONE_READ, &answer).send(&f.auth).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({"code": "anchor_scope"}));
    for key in [KEY_ONE_REVOKED, "fixture-unknown-key-never-print"] {
        assert!(matches!(
            f.auth.anchor_answer(key, &answer).await,
            Err(Error::Denied)
        ));
        let (status, _) = approver(key, &answer).send(&f.auth).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{key}");
    }
    f.auth.anchor_answer(KEY_ONE, &answer).await.unwrap();
}

/// Another person's key gets the same answer for someone else's code as for a code that never
/// was: no oracle.
#[tokio::test]
async fn answer_other_user_is_gone_like_unknown() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    assert_eq!(
        refusal(f.auth.anchor_answer(KEY_TWO, &f.head_answer(&code)).await),
        Some(AnchorRefusal::RequestGone)
    );
    let (status, other) = approver(KEY_TWO, &f.head_answer(&code)).send(&f.auth).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (unknown_status, unknown) = approver(KEY_ONE, &f.head_answer(UNKNOWN_CODE))
        .send(&f.auth)
        .await;
    assert_eq!(unknown_status, StatusCode::NOT_FOUND);
    assert_eq!(other, unknown);
    assert_eq!(other, json!({"code": "anchor_request_gone"}));
    // The owner's request is untouched.
    f.auth
        .anchor_answer(KEY_ONE, &f.head_answer(&code))
        .await
        .unwrap();
}

/// A 239- or 241-byte record, a 31- or 33-byte tag, and padded base64url are all `400`, and
/// none of them answers the request.
#[tokio::test]
async fn answer_wrong_widths_refused() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let good = f.head_answer(&code);
    let mut bad = Vec::new();
    for bytes in [ANCHOR_RECORD_BYTES - 1, ANCHOR_RECORD_BYTES + 1] {
        let mut answer = good.clone();
        answer.anchor_record = URL_SAFE_NO_PAD.encode(vec![7u8; bytes]);
        bad.push(answer);
    }
    for bytes in [TAG_BYTES - 1, TAG_BYTES + 1] {
        let mut answer = good.clone();
        answer.tag = URL_SAFE_NO_PAD.encode(vec![7u8; bytes]);
        bad.push(answer);
    }
    let mut with_padding = good.clone();
    with_padding.tag.push('=');
    bad.push(with_padding);
    for answer in &bad {
        assert!(matches!(
            f.auth.anchor_answer(KEY_ONE, answer).await,
            Err(Error::Invalid)
        ));
        let (status, _) = approver(KEY_ONE, answer).send(&f.auth).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        AnchorWait::Pending {}
    );
    f.auth.anchor_answer(KEY_ONE, &good).await.unwrap();
}

/// A body with a field the contract does not name, such as `k`, is `400` on every route.
#[tokio::test]
async fn answer_unknown_field_refused() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let mut body = serde_json::to_value(f.head_answer(&code)).unwrap();
    body["k"] = json!("x".repeat(43));
    let (status, _) = Call {
        path: "/auth/anchor-answer",
        origin: None,
        session: None,
        bearer: Some(KEY_ONE),
        body: body.to_string(),
    }
    .send(&f.auth)
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for (path, body) in [
        ("/auth/anchor-start", json!({"k": "x"})),
        ("/auth/anchor-wait", json!({"code": code, "k": "x"})),
    ] {
        let (status, _) = browser(path, "one", &body).send(&f.auth).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        AnchorWait::Pending {}
    );
}

/// Another deployment, another genesis, a wrong head and a future generation are each
/// `409 anchor_record_foreign`, and the request stays open for an honest answer.
#[tokio::test]
async fn answer_foreign_record_refused() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let head = f.head();
    let at = usize::try_from(head).unwrap();
    let foreign = [
        record(DeploymentId([32; 32]), head, f.heads[at], f.heads[0]),
        record(f.deployment, head, f.heads[at], Digest([9; 64])),
        record(f.deployment, head, f.heads[at - 1], f.heads[0]),
        record(f.deployment, head + 1, f.heads[at], f.heads[0]),
        record(f.deployment, u64::MAX, f.heads[at], f.heads[0]),
        // Generation 0 with a head other than the genesis digest.
        record(f.deployment, 0, f.heads[1], f.heads[0]),
    ];
    for record in foreign {
        let answer = Fixture::answer(&code, record);
        assert_eq!(
            refusal(f.auth.anchor_answer(KEY_ONE, &answer).await),
            Some(AnchorRefusal::RecordForeign)
        );
    }
    let (status, body) = approver(KEY_ONE, &Fixture::answer(&code, foreign[0]))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"code": "anchor_record_foreign"}));
    f.auth
        .anchor_answer(KEY_ONE, &f.head_answer(&code))
        .await
        .unwrap();
}

/// A non-zero `state_digest` (whole, or only its last byte), a wrong magic and the old `IFR1`
/// pin marker are each `400 anchor_record_shape` (contract §2 checks 2 to 4), and answer
/// nothing.
#[tokio::test]
async fn answer_nonzero_state_digest_refused() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let good = f.record_at(f.head());
    // `IAR1` (4) ‖ marker (4) ‖ deployment (32) ‖ generation (8) ‖ head (64) ‖ state_digest.
    let state = 4 + 4 + 32 + 8 + 64;
    let mut whole = good;
    whole[state..state + 64].fill(0xFF);
    let mut last = good;
    last[state + 63] = 1;
    let mut magic = good;
    magic[..4].copy_from_slice(b"IAR2");
    let mut marker = good;
    marker[4..8].copy_from_slice(b"IFR1");
    for shape in [whole, last, magic, marker] {
        assert!(check_record_shape(&shape).is_err());
        assert_eq!(
            refusal(
                f.auth
                    .anchor_answer(KEY_ONE, &Fixture::answer(&code, shape))
                    .await
            ),
            Some(AnchorRefusal::RecordShape)
        );
    }
    let (status, body) = approver(KEY_ONE, &Fixture::answer(&code, whole))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"code": "anchor_record_shape"}));
    assert!(check_record_shape(&good).is_ok());
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        AnchorWait::Pending {}
    );
}

/// An approver five generations behind the keeper is accepted, and the tab gets its record.
#[tokio::test]
async fn answer_stale_generation_accepted() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let stale = f.record_at(f.head() - 5);
    f.auth
        .anchor_answer(KEY_ONE, &Fixture::answer(&code, stale))
        .await
        .unwrap();
    assert_eq!(look(&f.auth, "one", &code).await.unwrap(), answered(stale));
}

/// A keeper still at genesis takes an approver at generation 0, whose head is the genesis
/// digest.
#[tokio::test]
async fn answer_at_genesis_accepted() {
    let f = fixture_with(0).await;
    assert_eq!(f.head(), 0);
    let code = start(&f.auth, "one").await;
    let genesis = record(f.deployment, 0, f.heads[0], f.heads[0]);
    f.auth
        .anchor_answer(KEY_ONE, &Fixture::answer(&code, genesis))
        .await
        .unwrap();
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        answered(genesis)
    );
}

/// A request takes one answer. A second is `409 anchor_answered`, and the tab gets the first.
#[tokio::test]
async fn answer_once() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let first = f.record_at(f.head());
    f.auth
        .anchor_answer(KEY_ONE, &Fixture::answer(&code, first))
        .await
        .unwrap();
    let second = Fixture::answer(&code, f.record_at(1));
    assert_eq!(
        refusal(f.auth.anchor_answer(KEY_ONE, &second).await),
        Some(AnchorRefusal::Answered)
    );
    let (status, body) = approver(KEY_ONE, &second).send(&f.auth).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"code": "anchor_answered"}));
    assert_eq!(look(&f.auth, "one", &code).await.unwrap(), answered(first));
}

/// A request lives exactly 600 s: open at 599, gone at 600 for the tab and the approver alike.
#[tokio::test]
async fn request_expires_at_600s() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let late = start(&f.auth, "one-b").await;
    f.at(NOW + 599);
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        AnchorWait::Pending {}
    );
    f.at(NOW + 600);
    assert_eq!(
        refusal(look(&f.auth, "one", &code).await),
        Some(AnchorRefusal::RequestGone)
    );
    assert_eq!(
        refusal(f.auth.anchor_answer(KEY_ONE, &f.head_answer(&late)).await),
        Some(AnchorRefusal::RequestGone)
    );
    assert_eq!(f.auth.anchor_requests_open(), 0);
}

/// Wait until a wait holds a request, so a test answers only after the claim.
async fn until_held(auth: &Auth) {
    for _ in 0..10_000 {
        if auth.anchor_waits_held() == 1 {
            return;
        }
        // sleep: the waiter runs in another task with no signal of its claim; poll it, bounded.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("no wait claimed the request");
}

/// Hold a wait on `code` for up to an hour in its own task, as session one.
fn hold_wait(auth: &Auth, code: &str) -> tokio::task::JoinHandle<super::super::Result<AnchorWait>> {
    let (auth, code) = (auth.clone(), code.to_owned());
    tokio::spawn(async move {
        auth.anchor_wait(&token("one"), &code, Some(Duration::from_secs(3600)))
            .await
    })
}

/// An answer wakes a held wait at once. The wait is given an hour, so it can end early only
/// by being woken: without the wake it would hold until the request's end. The bound below is a
/// liveness bound, not a speed check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_wakes_on_answer() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let waiter = hold_wait(&f.auth, &code);
    until_held(&f.auth).await;
    let record = f.record_at(f.head());
    f.auth
        .anchor_answer(KEY_ONE, &Fixture::answer(&code, record))
        .await
        .unwrap();
    let woken = tokio::time::timeout(Duration::from_secs(300), waiter)
        .await
        .expect("the answer did not wake the wait")
        .unwrap()
        .unwrap();
    assert_eq!(woken, answered(record));
    assert_eq!(f.auth.anchor_requests_open(), 0);
}

/// Without an answer, a wait holds the whole `Prefer: wait=10` window, then says `pending`, and
/// its claim is free again.
///
/// The tokio clock is paused only while the wait sits on its timer, never across a database
/// call. SQLite works on its own thread, outside the runtime: with the clock paused the runtime
/// looks idle, so tokio jumps the clock to the next timer, which is the pool's acquire deadline,
/// and the session read fails with `PoolTimedOut` under load. So the wait runs in its own task on
/// a running clock until it holds the request, the clock then steps through the window by hand,
/// and it runs again for the session read after the timer. The check is on tokio's clock, which
/// the step moves, not on wall time: the wait cannot end before `started + WAIT`, because its
/// timer starts after `started`.
#[tokio::test]
async fn wait_holds_10s_then_pending() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    assert_eq!(WAIT, Duration::from_secs(10));
    let started = tokio::time::Instant::now();
    let waiter = {
        let (auth, code) = (f.auth.clone(), code.clone());
        tokio::spawn(async move {
            let reply = auth.anchor_wait(&token("one"), &code, Some(WAIT)).await;
            (reply, tokio::time::Instant::now())
        })
    };
    until_held(&f.auth).await;
    tokio::time::pause();
    tokio::time::advance(WAIT).await;
    tokio::time::resume();
    let (reply, ended) = tokio::time::timeout(Duration::from_secs(300), waiter)
        .await
        .expect("the wait did not end with its window")
        .unwrap();
    let held = ended - started;
    assert_eq!(reply.unwrap(), AnchorWait::Pending {});
    assert!(held >= WAIT, "held {held:?}");
    assert_eq!(f.auth.anchor_waits_held(), 0);
    // Without the preference the reply comes at once, over HTTP too.
    let (status, body) = browser("/auth/anchor-wait", "one", &json!({"code": code}))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"state": "pending"}));
}

/// A request holds one wait at a time: a second is `409 anchor_waiting`. A wait that goes away
/// (its browser closed) frees the request for the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_one_per_request() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let first = hold_wait(&f.auth, &code);
    until_held(&f.auth).await;
    assert_eq!(
        refusal(f.auth.anchor_wait(&token("one"), &code, Some(WAIT)).await),
        Some(AnchorRefusal::Waiting)
    );
    let (status, body) = Call {
        path: "/auth/anchor-wait",
        origin: Some(ORIGIN),
        session: Some("one"),
        bearer: None,
        body: json!({"code": code}).to_string(),
    }
    .send(&f.auth)
    .await;
    // Without `Prefer` the HTTP wait only looks, so it does not claim and is not refused.
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"state": "pending"}))
    );
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert_eq!(f.auth.anchor_waits_held(), 0);
    let record = f.record_at(f.head());
    f.auth
        .anchor_answer(KEY_ONE, &Fixture::answer(&code, record))
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .anchor_wait(&token("one"), &code, Some(WAIT))
            .await
            .unwrap(),
        answered(record)
    );
}

/// Only the session that started may wait: another session of the same person, and another
/// person, get the same `404` as an unknown code. The answer stays for the right session.
#[tokio::test]
async fn wait_other_session_is_gone() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let record = f.record_at(f.head());
    f.auth
        .anchor_answer(KEY_ONE, &Fixture::answer(&code, record))
        .await
        .unwrap();
    for session in ["one-b", "two"] {
        assert_eq!(
            refusal(look(&f.auth, session, &code).await),
            Some(AnchorRefusal::RequestGone),
            "{session}"
        );
    }
    let (status, body) = browser("/auth/anchor-wait", "one-b", &json!({"code": code}))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"code": "anchor_request_gone"}));
    assert_eq!(look(&f.auth, "one", &code).await.unwrap(), answered(record));
}

/// Reading the answer removes the request: the next read and a late answer are both `404`.
#[tokio::test]
async fn read_removes_entry() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let record = f.record_at(f.head());
    f.auth
        .anchor_answer(KEY_ONE, &Fixture::answer(&code, record))
        .await
        .unwrap();
    assert_eq!(f.auth.anchor_requests_open(), 1);
    let (status, body) = browser("/auth/anchor-wait", "one", &json!({"code": code}))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_value::<AnchorWait>(body).unwrap(),
        answered(record)
    );
    assert_eq!(f.auth.anchor_requests_open(), 0);
    assert_eq!(
        refusal(look(&f.auth, "one", &code).await),
        Some(AnchorRefusal::RequestGone)
    );
    assert_eq!(
        refusal(f.auth.anchor_answer(KEY_ONE, &f.head_answer(&code)).await),
        Some(AnchorRefusal::RequestGone)
    );
}

/// A new start in the same session replaces the older request, which is gone at once.
#[tokio::test]
async fn start_replaces_older_in_session() {
    let f = fixture().await;
    let older = start(&f.auth, "one").await;
    let newer = start(&f.auth, "one").await;
    assert_ne!(older, newer);
    assert_eq!(f.auth.anchor_requests_open(), 1);
    assert_eq!(
        refusal(look(&f.auth, "one", &older).await),
        Some(AnchorRefusal::RequestGone)
    );
    assert_eq!(
        look(&f.auth, "one", &newer).await.unwrap(),
        AnchorWait::Pending {}
    );
}

/// Open [`MAX_REQUESTS`] requests at `now` on `table`, each for a different person.
fn fill(table: &AnchorRelays, now: i64) {
    for n in 0..MAX_REQUESTS {
        table
            .open(
                &format!("code-{n:011}"),
                &format!("person-{n}"),
                &format!("session-{n}"),
                &[],
                now,
            )
            .unwrap();
    }
}

/// One person holds at most three open requests (`429 anchor_too_many` with `Retry-After`), and
/// the server at most [`MAX_REQUESTS`].
#[tokio::test]
async fn caps_per_user_and_total() {
    let f = fixture().await;
    for session in ["one", "one-b", "one-c"] {
        start(&f.auth, session).await;
    }
    assert_eq!(MAX_PER_PERSON, 3);
    assert_eq!(
        refusal(f.auth.anchor_start(&token("one-d"), NOW).await),
        Some(AnchorRefusal::TooMany)
    );
    let response = router(f.auth.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/anchor-start")
                .header("Content-Type", "application/json")
                .header("Origin", ORIGIN)
                .header(
                    "Cookie",
                    format!("__Host-infraternal-session-0-1={}", token("one-d")),
                )
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()["retry-after"], "60");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"code": "anchor_too_many"})
    );
    // Another person is not held back by one at their cap.
    start(&f.auth, "two").await;

    // The server's cap, on the table itself: many people, one request each.
    let table = AnchorRelays::default();
    fill(&table, NOW);
    assert!(matches!(
        table.open("code-overflowing", "someone", "session-new", &[], NOW),
        Err(Error::Anchor(AnchorRefusal::TooMany))
    ));
}

/// Starts and answers each have a per-person budget a minute; wrong codes spend the answer
/// budget too. The next minute is free again.
#[tokio::test]
async fn budgets_per_person() {
    let f = fixture().await;
    for _ in 0..STARTS_PER_MINUTE {
        start(&f.auth, "one").await;
    }
    assert!(matches!(
        f.auth.anchor_start(&token("one"), NOW).await,
        Err(Error::Throttled)
    ));
    // Another person has their own budget.
    start(&f.auth, "two").await;
    for _ in 0..ANSWERS_PER_MINUTE {
        assert_eq!(
            refusal(
                f.auth
                    .anchor_answer(KEY_ONE, &f.head_answer(UNKNOWN_CODE))
                    .await
            ),
            Some(AnchorRefusal::RequestGone)
        );
    }
    let (status, _) = approver(KEY_ONE, &f.head_answer(UNKNOWN_CODE))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    f.at(NOW + 60);
    let code = start(&f.auth, "one").await;
    f.auth
        .anchor_answer(KEY_ONE, &f.head_answer(&code))
        .await
        .unwrap();
}

/// Signing out drops the session's request: the approver's answer finds it gone, the wait is
/// `401`, and at the cap its place goes to a new start.
#[tokio::test]
async fn sign_out_drops_entry() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    f.auth.logout(&token("one")).await.unwrap();
    assert_eq!(
        refusal(f.auth.anchor_answer(KEY_ONE, &f.head_answer(&code)).await),
        Some(AnchorRefusal::RequestGone)
    );
    assert_eq!(f.auth.anchor_requests_open(), 0);
    assert!(matches!(
        look(&f.auth, "one", &code).await,
        Err(Error::Denied)
    ));

    for session in ["one-b", "one-c"] {
        start(&f.auth, session).await;
    }
    let ended = start(&f.auth, "one-d").await;
    f.auth.logout(&token("one-d")).await.unwrap();
    add_session(&f.auth, "one-e", "one").await;
    start(&f.auth, "one-e").await;
    assert_eq!(f.auth.anchor_requests_open(), 3);
    assert_eq!(
        refusal(f.auth.anchor_answer(KEY_ONE, &f.head_answer(&ended)).await),
        Some(AnchorRefusal::RequestGone)
    );
}

/// A restart forgets every request: a new auth store over the same database and keeper finds
/// none.
#[tokio::test]
async fn restart_forgets() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let mut restarted = Auth::new(f.auth.pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();
    restarted.set_test_http_time(NOW);
    restarted.join_keeper.clone_from(&f.auth.join_keeper);
    assert_eq!(
        refusal(
            restarted
                .anchor_answer(KEY_ONE, &f.head_answer(&code))
                .await
        ),
        Some(AnchorRefusal::RequestGone)
    );
    assert_eq!(
        refusal(look(&restarted, "one", &code).await),
        Some(AnchorRefusal::RequestGone)
    );
}

/// Row counts of every table in the database.
async fn row_counts(auth: &Auth) -> Vec<(String, i64)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&auth.pool)
    .await
    .unwrap();
    let mut counts = Vec::new();
    for table in tables {
        // Safe to splice: every name comes from `sqlite_master` just above, never from input,
        // and it is quoted as an identifier.
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM \"{table}\""
        )))
        .fetch_one(&auth.pool)
        .await
        .unwrap();
        counts.push((table, count));
    }
    counts
}

/// A whole flow over HTTP, refusals included, adds or removes no row anywhere and writes no
/// audit row.
#[tokio::test]
async fn nothing_persisted() {
    let f = fixture().await;
    let before = row_counts(&f.auth).await;
    let (_, started) = browser("/auth/anchor-start", "one", &json!({}))
        .send(&f.auth)
        .await;
    let code = started["code"].as_str().unwrap().to_owned();
    let answer = f.head_answer(&code);
    assert_eq!(
        approver(KEY_ONE_READ, &answer).send(&f.auth).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        approver(KEY_ONE, &answer).send(&f.auth).await.0,
        StatusCode::OK
    );
    assert_eq!(
        approver(KEY_ONE, &answer).send(&f.auth).await.0,
        StatusCode::CONFLICT
    );
    let (status, _) = browser("/auth/anchor-wait", "one", &json!({"code": code}))
        .send(&f.auth)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row_counts(&f.auth).await, before);
    let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mesh_audit")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(audit, 0);
}

/// Everything the test log subscriber printed.
#[derive(Clone, Default)]
struct Printed(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Printed {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Printed {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// No log line, at any level, holds the code, the record, the tag, the bearer or the session
/// cookie, whether a call succeeds or is refused. The keeper read runs on a blocking thread this
/// capture does not see; it takes only the generation and logs nothing.
#[tokio::test]
async fn logs_hold_no_payload() {
    let f = fixture().await;
    let printed = Printed::default();
    // With a single registered subscriber the tracing library may decide from another thread
    // that a line is unwanted. A second one, kept alive, makes it ask every subscriber.
    let _other = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .finish(),
    );
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(printed.clone())
            .finish(),
    );
    let (_, started) = browser("/auth/anchor-start", "one", &json!({}))
        .send(&f.auth)
        .await;
    let code = started["code"].as_str().unwrap().to_owned();
    let answer = f.head_answer(&code);
    // One flipped genesis-digest byte, and one set `state_digest` byte (its last, at 175).
    let mut foreign = f.record_at(f.head());
    foreign[200] ^= 1;
    let mut shape = f.record_at(f.head());
    shape[175] = 1;
    for (key, body) in [
        (KEY_ONE_READ, answer.clone()),
        (KEY_TWO, answer.clone()),
        (KEY_ONE, Fixture::answer(&code, foreign)),
        (KEY_ONE, Fixture::answer(&code, shape)),
        (KEY_ONE, answer.clone()),
        (KEY_ONE, answer.clone()),
    ] {
        approver(key, &body).send(&f.auth).await;
    }
    for _ in 0..2 {
        browser("/auth/anchor-wait", "one", &json!({"code": code}))
            .send(&f.auth)
            .await;
    }
    let text = String::from_utf8(printed.0.lock().unwrap().clone()).unwrap();
    for secret in [
        code.as_str(),
        answer.anchor_record.as_str(),
        &answer.anchor_record[..43],
        answer.tag.as_str(),
        KEY_ONE,
        KEY_ONE_READ,
        KEY_TWO,
        token("one").as_str(),
        hash(KEY_ONE).as_str(),
        hash(&token("one")).as_str(),
    ] {
        assert!(!text.contains(secret), "a log line holds {secret}");
    }
}

/// The tab's two routes need the primary origin: another origin, or none, is `401` and opens
/// nothing.
#[tokio::test]
async fn wrong_origin_refused() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    for (path, body) in [
        ("/auth/anchor-start", json!({})),
        ("/auth/anchor-wait", json!({"code": code})),
    ] {
        for origin in [Some("https://evil.example.test"), None] {
            let (status, _) = Call {
                path,
                origin,
                session: Some("one"),
                bearer: None,
                body: body.to_string(),
            }
            .send(&f.auth)
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} {origin:?}");
        }
    }
    assert_eq!(f.auth.anchor_requests_open(), 1);
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        AnchorWait::Pending {}
    );
}

/// Bodies over 1 KiB are `400` before parsing, on each route; an answer padded to exactly
/// 1 KiB is still read. A body that is not JSON is `400` too.
#[tokio::test]
async fn body_over_1kib_refused() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let answer = serde_json::to_string(&f.head_answer(&code)).unwrap();
    let over = Call {
        path: "/auth/anchor-answer",
        origin: None,
        session: None,
        bearer: Some(KEY_ONE),
        body: padded(&answer, 1025),
    };
    assert_eq!(over.send(&f.auth).await.0, StatusCode::BAD_REQUEST);
    for path in ["/auth/anchor-start", "/auth/anchor-wait"] {
        let call = Call {
            path,
            origin: Some(ORIGIN),
            session: Some("one-b"),
            bearer: None,
            body: padded("{}", 1025),
        };
        assert_eq!(
            call.send(&f.auth).await.0,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    let garbage = Call {
        path: "/auth/anchor-start",
        origin: Some(ORIGIN),
        session: Some("one-b"),
        bearer: None,
        body: "not json".to_owned(),
    };
    assert_eq!(garbage.send(&f.auth).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(f.auth.anchor_requests_open(), 1);
    let exact = Call {
        path: "/auth/anchor-answer",
        origin: None,
        session: None,
        bearer: Some(KEY_ONE),
        body: padded(&answer, 1024),
    };
    assert_eq!(exact.send(&f.auth).await.0, StatusCode::OK);
}

/// Without a roster keeper every route is `503 anchor_unavailable`, after the caller's own
/// authentication.
#[tokio::test]
async fn no_keeper_or_genesis_is_503() {
    let auth = auth_store().await;
    let unavailable = json!({"code": "anchor_unavailable"});
    let (status, body) = browser("/auth/anchor-start", "one", &json!({}))
        .send(&auth)
        .await;
    assert_eq!(
        (status, &body),
        (StatusCode::SERVICE_UNAVAILABLE, &unavailable)
    );
    let (status, body) = browser("/auth/anchor-wait", "one", &json!({"code": UNKNOWN_CODE}))
        .send(&auth)
        .await;
    assert_eq!(
        (status, &body),
        (StatusCode::SERVICE_UNAVAILABLE, &unavailable)
    );
    let answer = Fixture::answer(
        UNKNOWN_CODE,
        record(DeploymentId([1; 32]), 0, Digest([2; 64]), Digest([2; 64])),
    );
    let (status, body) = approver(KEY_ONE, &answer).send(&auth).await;
    assert_eq!(
        (status, &body),
        (StatusCode::SERVICE_UNAVAILABLE, &unavailable)
    );
    // Authentication still comes first.
    assert_eq!(
        approver(KEY_ONE_REVOKED, &answer).send(&auth).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(auth.anchor_requests_open(), 0);
}

/// Expired requests give back their places: a person at the cap can start again once their
/// requests end, and so can a full server.
#[tokio::test]
async fn expired_entries_free_caps() {
    let f = fixture().await;
    for session in ["one", "one-b", "one-c"] {
        start(&f.auth, session).await;
    }
    assert_eq!(
        refusal(f.auth.anchor_start(&token("one-d"), NOW).await),
        Some(AnchorRefusal::TooMany)
    );
    f.at(NOW + 600);
    start(&f.auth, "one-d").await;
    assert_eq!(f.auth.anchor_requests_open(), 1);

    let table = AnchorRelays::default();
    fill(&table, NOW);
    table
        .open(
            "code-after-expiry",
            "someone",
            "session-new",
            &[],
            NOW + 600,
        )
        .unwrap();
    assert_eq!(table.open_requests(), 1);
}

/// The sample at percentile `p` of `samples`, which it sorts.
fn percentile(samples: &mut [Duration], p: usize) -> Duration {
    samples.sort_unstable();
    samples[(samples.len() * p / 100).min(samples.len() - 1)]
}

/// Answer-to-wake latency over many rounds, printed as p50 and p99 (plan §Wait). Ignored in
/// ordinary runs: the build-std runner runs it with `--ignored --nocapture` and reports the
/// numbers. It asserts nothing about speed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "timing report for the build-std runner; functional tests assert no speed"]
async fn wait_wake_latency_report() {
    const ROUNDS: i64 = 200;
    let f = fixture().await;
    let record = f.record_at(f.head());
    let mut whole = Vec::new();
    let mut answer_call = Vec::new();
    for round in 0..ROUNDS {
        // A new minute each round keeps the per-person budgets out of the measurement.
        f.at(NOW + round * 60);
        let code = start(&f.auth, "one").await;
        let waiter = hold_wait(&f.auth, &code);
        until_held(&f.auth).await;
        let sent = Instant::now();
        f.auth
            .anchor_answer(KEY_ONE, &Fixture::answer(&code, record))
            .await
            .unwrap();
        answer_call.push(sent.elapsed());
        assert_eq!(waiter.await.unwrap().unwrap(), answered(record));
        whole.push(sent.elapsed());
    }
    println!(
        "anchor wake (n={ROUNDS}): answer call p50 {:?} p99 {:?}; answer start to wait return p50 {:?} p99 {:?}",
        percentile(&mut answer_call, 50),
        percentile(&mut answer_call, 99),
        percentile(&mut whole, 50),
        percentile(&mut whole, 99),
    );
}

/// A percent-encoded spelling of an anchor route (`%2D` or `%2d` for the hyphen) misses the
/// exact path, with its 1 KiB cap, lane and `Cookie` strip. The generic route decodes it back
/// to the same action, so it must refuse it, and nothing may change (review P3-1).
#[tokio::test]
async fn percent_encoded_anchor_paths_refused() {
    let f = fixture().await;
    let code = start(&f.auth, "one").await;
    let answer = serde_json::to_string(&f.head_answer(&code)).unwrap();
    for path in ["/auth/anchor%2Danswer", "/auth/anchor%2danswer"] {
        let call = Call {
            path,
            origin: None,
            session: None,
            bearer: Some(KEY_ONE),
            body: answer.clone(),
        };
        assert_eq!(
            call.send(&f.auth).await.0,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    assert_eq!(
        look(&f.auth, "one", &code).await.unwrap(),
        AnchorWait::Pending {}
    );
    for (path, body) in [
        ("/auth/anchor%2Dstart", json!({})),
        ("/auth/anchor%2dstart", json!({})),
        ("/auth/anchor%2Dwait", json!({"code": code})),
        ("/auth/anchor%2dwait", json!({"code": code})),
    ] {
        assert_eq!(
            browser(path, "one-b", &body).send(&f.auth).await.0,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    assert_eq!(f.auth.anchor_requests_open(), 1);
    // The exact path still takes the same answer.
    let exact = Call {
        path: "/auth/anchor-answer",
        origin: None,
        session: None,
        bearer: Some(KEY_ONE),
        body: answer,
    };
    assert_eq!(exact.send(&f.auth).await.0, StatusCode::OK);
}

/// A start that is refused leaves the session's older request in place. A start that fits
/// replaces it (review P3-7).
#[test]
fn refused_start_keeps_older_request() {
    let table = AnchorRelays::default();
    table
        .open("code-older", "person", "session", &[], NOW)
        .unwrap();
    table
        .open("code-other", "someone", "session-other", &[], NOW)
        .unwrap();
    assert_eq!(
        table.begin_start("person", "session", NOW).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(table.open_requests(), 2);
    // Refused: the new code collides with an open request. Nothing changes.
    assert!(matches!(
        table.open("code-other", "person", "session", &[], NOW),
        Err(Error::Anchor(AnchorRefusal::TooMany))
    ));
    assert_eq!(table.open_requests(), 2);
    assert!(matches!(
        table.take_or_claim(code_hash("code-older"), "person", "session", false, NOW),
        Ok(Look::Pending)
    ));
    // Accepted: the session's older request is gone, the other person's stays.
    table
        .open("code-newer", "person", "session", &[], NOW)
        .unwrap();
    assert_eq!(table.open_requests(), 2);
    assert!(matches!(
        table.take_or_claim(code_hash("code-older"), "person", "session", false, NOW),
        Err(Error::Anchor(AnchorRefusal::RequestGone))
    ));
}

/// The first-anchor contract's shared vectors, run through the relay's own record check until
/// the FA2 codec replaces it (review P3-3). The relay keeps one refusal for every shape
/// reason, so this pins which bytes it accepts, not the reason. Wrong lengths never reach the
/// check: the answer's field decoder refuses them.
#[test]
fn record_shape_matches_contract_vectors() {
    const VECTORS: &str = include_str!("../../../../contracts/vectors/first-anchor/vectors.txt");
    let unhex = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    };
    let (mut accepted, mut shape, mut length) = (0, 0, 0);
    let mut section = "";
    for line in VECTORS.lines() {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name;
            continue;
        }
        match section {
            "anchor_record" => {
                if let Some(hex) = line.strip_prefix("anchor_record=") {
                    let record: [u8; ANCHOR_RECORD_BYTES] = unhex(hex).try_into().unwrap();
                    check_record_shape(&record).unwrap();
                    accepted += 1;
                }
            }
            "refused_anchor_records" if !line.starts_with('#') && !line.is_empty() => {
                let field = |key: &str| {
                    line.split_whitespace()
                        .find_map(|word| word.strip_prefix(key))
                        .unwrap()
                };
                let bytes = unhex(field("bytes="));
                if field("reason=") == "anchor_length" {
                    assert_ne!(bytes.len(), ANCHOR_RECORD_BYTES, "{line}");
                    let request = AnchorAnswerRequest {
                        code: UNKNOWN_CODE.to_owned(),
                        anchor_record: URL_SAFE_NO_PAD.encode(bytes),
                        tag: URL_SAFE_NO_PAD.encode(TAG),
                    };
                    assert!(request.decode().is_none(), "{line}");
                    length += 1;
                } else {
                    let record: [u8; ANCHOR_RECORD_BYTES] = bytes.try_into().unwrap();
                    assert!(
                        matches!(
                            check_record_shape(&record),
                            Err(Error::Anchor(AnchorRefusal::RecordShape))
                        ),
                        "{line}"
                    );
                    shape += 1;
                }
            }
            _ => {}
        }
    }
    assert_eq!((accepted, shape, length), (1, 5, 3));
}
