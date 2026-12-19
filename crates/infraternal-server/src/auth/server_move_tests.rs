//! "Move to a new address" (D478, #784) against real passkey ceremonies: the software
//! authenticator signs for one RP ID and the verifiers are the shipping webauthn-rs ones.
//!
//! What these prove:
//! - the start needs the owner's exact-address tap, and only one move can be open;
//! - an old passkey signs in on the new origin through Related Origin Requests, and its tap
//!   adds the new-address passkey (M2), which then counts on its own;
//! - no app opens before that passkey exists, whether the sign-in came by handoff or old passkey;
//! - an old passkey never satisfies a new-address ceremony, nor the reverse;
//! - a handoff code is single use, needs a live old-origin session, moves that session and
//!   dies with its move;
//! - the browser that starts the move keeps its cookie for its handoff;
//! - an old-origin session authenticates nothing, whatever origin it is sent with;
//! - a registration finishes only under the RP ID it started with;
//! - keeping the new address needs the owner's new passkey;
//! - reading the roster never pushes, and a machine's confirmation counts for its move only;
//! - the moved notice reaches HTTP/2 clients, which send no `Host`;
//! - two ends at once leave one whole outcome, and a member gets no move action;
//! - every other route that reads `sessions` itself (people list, recovery waiver, Console
//!   revoke, the CA gate, unlock) refuses an old-address session too;
//! - the old origin may only read the move and start a handoff over HTTP;
//! - the end (either way) needs its own tap and cleans the address it gives up;
//! - a restart reads the committed move.
//! - on a server whose passkeys belong to a parent domain, a registration racing the move
//!   stores nothing, the pin follows the current address and comes back on "move back", the
//!   old (parent) passkeys keep working through the window, and a start from the old
//!   configuration lands on the kept address.
use super::*;
use axum::{body::Body, http::Request, http::StatusCode};

/// The new address every test moves to.
const NEW: &str = "https://new.example.test";
/// The RP ID of [`NEW`].
const NEW_RP: &str = "new.example.test";

/// Start the move to `NEW` with a real start tap bound to the session.
async fn start_move(f: &Fixture, now: i64) -> Value {
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"server.move.start","address":NEW}),
        now,
    )
    .await;
    f.auth.move_start(&f.session, NEW, now).await.unwrap()
}

/// Sign in on the new origin with the old passkey through Related Origin Requests, with a
/// `passkey.add` tap, then make the new-address passkey. Returns the new session and passkey.
async fn make_new_passkey(f: &mut Fixture, now: i64) -> (String, Software) {
    let start = f
        .auth
        .login_start_at(&f.user, Some(&TapAction::AddPasskey), true, now)
        .await
        .unwrap();
    // The old passkey signs for the old RP ID; the browser reports the new origin.
    let proof = f.software.login(&start, NEW, true);
    let session = f
        .auth
        .login_finish(str_field(&start, "ceremony"), proof, "laptop", now)
        .await
        .unwrap();
    let add = f.auth.add_start(&session, now).await.unwrap();
    assert_eq!(add["options"]["publicKey"]["rp"]["id"], NEW_RP);
    let mut fresh = Software::new();
    fresh.rp_id = NEW_RP;
    let wrap = browser_wrap(&fresh.prf(&add), &f.dek, &f.user, "passkey");
    f.auth
        .registration_finish(
            str_field(&add, "ceremony"),
            fresh.registration(&add, NEW, true),
            wrap,
            None,
            now,
        )
        .await
        .unwrap();
    (session, fresh)
}

/// Starting needs the owner's tap bound to the exact new address, and opens one move only.
#[tokio::test]
async fn the_start_needs_the_owners_exact_tap_and_opens_one_move() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    // No tap: refused, nothing changes.
    assert!(f.auth.move_start(&f.session, NEW, NOW).await.is_err());
    // A tap for another address: refused.
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"server.move.start","address":"https://other.example.test"}),
        NOW,
    )
    .await;
    assert!(f.auth.move_start(&f.session, NEW, NOW).await.is_err());
    assert_eq!(&*f.auth.origin(), ORIGIN);
    // A differently spelled address is refused before any ceremony.
    assert!(
        TapAction::StartMove {
            address: format!("{NEW}/")
        }
        .validate()
        .is_err()
    );

    start_move(&f, NOW + 1).await;
    let addresses = f.auth.addresses();
    assert_eq!(&*addresses.primary, NEW);
    assert!(addresses.is_previous(Some(ORIGIN)));
    let stamped: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE rp_id='auth.example.test'")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(stamped, 1);
    // The person has no passkey for the new address yet (M2).
    assert!(f.auth.needs_move_passkey(&f.user).await.unwrap());

    // A second start while one is open is refused, even with a fresh tap.
    let other = tapped_session(
        &f.auth,
        &f.user,
        json!({"kind":"server.move.start","address":"https://third.example.test"}),
        NOW + 2,
    )
    .await;
    assert!(
        f.auth
            .move_start(&other, "https://third.example.test", NOW + 2)
            .await
            .is_err()
    );
}

/// An old passkey signs in on the new address (related origins), and that tap adds the new passkey (M2).
#[tokio::test]
async fn an_old_passkey_signs_in_on_the_new_origin_and_its_tap_adds_the_new_passkey() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    start_move(&f, NOW).await;

    // An old passkey never satisfies a ceremony for the new address.
    assert!(
        f.auth
            .login_start_at(&f.user, None, false, NOW)
            .await
            .is_err()
    );
    let discoverable = f
        .auth
        .discoverable_login_start_at(NOW, None, None, false)
        .await
        .unwrap();
    let proof = f.software.login(&discoverable, NEW, true);
    assert!(
        f.auth
            .login_finish(str_field(&discoverable, "ceremony"), proof, "x", NOW)
            .await
            .is_err()
    );
    // An unrelated origin is still refused for the old passkey.
    let start = f
        .auth
        .login_start_at(&f.user, None, true, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, "https://evil.example.test", true);
    assert!(
        f.auth
            .login_finish(str_field(&start, "ceremony"), proof, "x", NOW)
            .await
            .is_err()
    );

    let (_, mut fresh) = make_new_passkey(&mut f, NOW + 1).await;
    assert!(!f.auth.needs_move_passkey(&f.user).await.unwrap());
    assert_eq!(f.auth.current_passkey_count(&f.user).await.unwrap(), 1);

    // The new passkey signs in on the new origin, and is refused in an old-address ceremony.
    let start = f
        .auth
        .login_start_at(&f.user, None, false, NOW + 2)
        .await
        .unwrap();
    let proof = fresh.login(&start, NEW, true);
    f.auth
        .login_finish(str_field(&start, "ceremony"), proof, "phone", NOW + 2)
        .await
        .unwrap();
    let old = f
        .auth
        .discoverable_login_start_at(NOW + 2, None, None, true)
        .await
        .unwrap();
    let proof = fresh.login(&old, NEW, true);
    assert!(
        f.auth
            .login_finish(str_field(&old, "ceremony"), proof, "x", NOW + 2)
            .await
            .is_err()
    );
}

/// The new passkey is required at once (M2, owner 2026-12-09: "we shouldn't delay making new
/// passkeys"): a sign-in carried over by the handoff, or made with an old passkey, opens no app
/// until the person made a passkey for the new address. There is no "Later".
#[tokio::test]
async fn no_app_opens_before_the_new_passkey_exists() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    // No move: nothing to make first.
    assert!(f.auth.may_open_app(&f.user).await);
    start_move(&f, NOW).await;

    // The handoff moves the sign-in, not the requirement.
    let handoff = f
        .auth
        .move_handoff_start(&f.session, NOW + 1)
        .await
        .unwrap();
    let moved = f
        .auth
        .move_handoff_redeem(str_field(&handoff, "code"), NOW + 1)
        .await
        .unwrap();
    assert_eq!(
        f.auth.session(&moved, NOW + 1).await.unwrap().user_id,
        f.user
    );
    assert!(!f.auth.may_open_app(&f.user).await);

    // A plain sign-in with the old passkey (no `passkey.add` tap) does not count either.
    let start = f
        .auth
        .login_start_at(&f.user, None, true, NOW + 2)
        .await
        .unwrap();
    let proof = f.software.login(&start, NEW, true);
    f.auth
        .login_finish(str_field(&start, "ceremony"), proof, "phone", NOW + 2)
        .await
        .unwrap();
    assert!(!f.auth.may_open_app(&f.user).await);

    // Once the passkey for the new address exists, the app opens, on every browser of the person.
    make_new_passkey(&mut f, NOW + 3).await;
    assert!(f.auth.may_open_app(&f.user).await);
}

/// A handoff code moves one live old session once, keeping its last tap and deadline (M4).
#[tokio::test]
async fn a_handoff_code_moves_one_live_old_session_once() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    // No move: no handoff.
    assert!(f.auth.move_handoff_start(&f.session, NOW).await.is_err());
    start_move(&f, NOW).await;

    let handoff = f
        .auth
        .move_handoff_start(&f.session, NOW + 1)
        .await
        .unwrap();
    assert_eq!(handoff["to"], NEW);
    let code = str_field(&handoff, "code").to_owned();
    let fresh_before: i64 = sqlx::query_scalar("SELECT fresh FROM sessions WHERE token_hash=?")
        .bind(hash(&f.session))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    let moved = f.auth.move_handoff_redeem(&code, NOW + 2).await.unwrap();
    let session = f.auth.session(&moved, NOW + 2).await.unwrap();
    assert_eq!(session.user_id, f.user);
    // The moved session is live (not pending) and keeps the old last-tap time: a handoff is
    // not a passkey tap, so it opens no admin window.
    let (unlocked, fresh): (bool, i64) =
        sqlx::query_as("SELECT unlocked,fresh FROM sessions WHERE token_hash=?")
            .bind(hash(&moved))
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(unlocked);
    assert_eq!(fresh, fresh_before);
    // The old session is gone and the code is spent.
    assert!(f.auth.session(&f.session, NOW + 2).await.is_err());
    assert!(f.auth.move_handoff_redeem(&code, NOW + 2).await.is_err());
    // A session of the new address cannot start a handoff.
    assert!(f.auth.move_handoff_start(&moved, NOW + 3).await.is_err());

    // An expired code is refused and leaves the old session in place.
    let old = random();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &old, &f.user, "tablet", NOW + 4, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE sessions SET address=? WHERE token_hash=?")
        .bind(ORIGIN)
        .bind(hash(&old))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let late = f.auth.move_handoff_start(&old, NOW + 5).await.unwrap();
    assert!(
        f.auth
            .move_handoff_redeem(
                str_field(&late, "code"),
                NOW + 5 + server_move::HANDOFF_SECONDS
            )
            .await
            .is_err()
    );
    // The old session stays in place for a later handoff, and authenticates nothing itself.
    assert!(f.auth.session(&old, NOW + 6).await.is_err());
    assert!(f.auth.move_handoff_start(&old, NOW + 6).await.is_ok());
}

/// Ending the move on the new address ends old passkeys and old sessions (M1, M5).
#[tokio::test]
async fn keeping_the_new_address_ends_old_passkeys_and_old_sessions() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    start_move(&f, NOW).await;
    let (session, _) = make_new_passkey(&mut f, NOW + 1).await;
    let roster = f.auth.move_roster(&session, NOW + 1).await.unwrap();
    assert_eq!(roster["people"][0]["moved"], true);
    // The owner's old-origin browser has not moved yet.
    assert_eq!(roster["browsers"].as_array().unwrap().len(), 1);

    // The end needs its own tap (M5).
    assert!(
        f.auth
            .move_end(&session, server_move::Keep::New, NOW + 2)
            .await
            .is_err()
    );
    bind_tap(
        &f.auth,
        &session,
        json!({"kind":"server.move.end","keep":"new"}),
        NOW + 2,
    )
    .await;
    f.auth
        .move_end(&session, server_move::Keep::New, NOW + 2)
        .await
        .unwrap();
    let addresses = f.auth.addresses();
    assert_eq!(&*addresses.primary, NEW);
    assert!(addresses.previous.is_none());
    assert!(f.auth.session(&f.session, NOW + 3).await.is_err());
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE rp_id IS NOT NULL")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    // Old passkeys are refused for good.
    assert!(
        f.auth
            .login_start_at(&f.user, None, true, NOW + 3)
            .await
            .is_err()
    );

    // A restart lands on the new address even if the service still names the old one.
    let again = Auth::new(f.auth.pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();
    assert_eq!(&*again.origin(), NEW);
    assert_eq!(
        server_move::home_origin(&f.auth.pool, NEW).await.unwrap(),
        ORIGIN
    );
}

/// Moving back restores the old address and drops passkeys made for the new one.
#[tokio::test]
async fn moving_back_restores_the_old_address_and_drops_the_new_passkeys() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    start_move(&f, NOW).await;
    let (session, _) = make_new_passkey(&mut f, NOW + 1).await;
    // A restart while the move is open keeps both addresses.
    let again = Auth::new(f.auth.pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();
    assert!(again.addresses().is_previous(Some(ORIGIN)));
    assert_eq!(&*again.origin(), NEW);

    bind_tap(
        &f.auth,
        &session,
        json!({"kind":"server.move.end","keep":"old"}),
        NOW + 2,
    )
    .await;
    f.auth
        .move_end(&session, server_move::Keep::Old, NOW + 2)
        .await
        .unwrap();
    assert_eq!(&*f.auth.origin(), ORIGIN);
    // The new-address session ended; the old one is current again.
    assert!(f.auth.session(&session, NOW + 3).await.is_err());
    assert!(f.auth.session(&f.session, NOW + 3).await.is_ok());
    assert_eq!(f.auth.current_passkey_count(&f.user).await.unwrap(), 1);
    // The old passkey works again on the old origin.
    let start = f.auth.login_start(&f.user, NOW + 3).await.unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    f.auth
        .login_finish(str_field(&start, "ceremony"), proof, "laptop", NOW + 3)
        .await
        .unwrap();
}

/// `INFRATERNAL_SERVER_MOVE_BACK=1` cancels an open move at startup, audited.
#[tokio::test]
async fn the_service_can_cancel_an_open_move_at_startup() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    assert!(f.auth.cancel_open_move_at_start(NOW + 1).await.unwrap());
    assert_eq!(&*f.auth.origin(), ORIGIN);
    assert!(!f.auth.cancel_open_move_at_start(NOW + 1).await.unwrap());
    let again = Auth::new(f.auth.pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();
    assert_eq!(&*again.origin(), ORIGIN);
    assert!(again.addresses().previous.is_none());
    assert!(again.session(&f.session, NOW + 2).await.is_ok());
}

/// Send one `/auth/{action}` request with an `Origin` and a session cookie.
async fn post(
    auth: &Auth,
    action: &str,
    origin: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = super::router(auth.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/auth/{action}"))
                .header("Origin", origin)
                .header("Cookie", format!("__Host-infraternal-session-0-1={token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// GET one path from the auth router.
async fn get(auth: &Auth, path: &str) -> axum::response::Response {
    super::router(auth.clone())
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Over HTTP the old origin may only read the move and start a handoff; the probe answers only the primary.
#[tokio::test]
async fn over_http_the_old_origin_may_only_read_the_move_and_start_a_handoff() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    // Before a move, Related Origin Requests are not offered.
    assert_eq!(
        get(&f.auth, "/.well-known/webauthn").await.status(),
        StatusCode::NOT_FOUND
    );
    start_move(&f, NOW).await;

    let wellknown = get(&f.auth, "/.well-known/webauthn").await;
    assert_eq!(wellknown.status(), StatusCode::OK);
    let bytes = wellknown.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"origins":[NEW]})
    );

    let (status, body) = post(&f.auth, "move-status", ORIGIN, &f.session, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["here"], "previous");
    assert_eq!(body["primary"], NEW);
    // Every other action from the old origin is refused, even with a live old session.
    for action in ["session", "wraps", "move-roster", "account-summary"] {
        let (status, _) = post(&f.auth, action, ORIGIN, &f.session, json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{action}");
    }
    // A handoff can only start from the old origin.
    let (status, _) = post(&f.auth, "move-handoff-start", NEW, &f.session, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, handoff) =
        post(&f.auth, "move-handoff-start", ORIGIN, &f.session, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    // And can only be redeemed on the new one.
    let code = json!({"token": handoff["code"]});
    let (status, _) = post(&f.auth, "move-handoff-redeem", ORIGIN, "", code.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = post(&f.auth, "move-handoff-redeem", NEW, "", code).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The reachability probe answers with a MAC of the nonce, readable only by the primary.
    let probe = get(
        &f.auth,
        "/.well-known/infraternal-move?nonce=0123456789abcdef0123456789abcdef",
    )
    .await;
    assert_eq!(probe.status(), StatusCode::OK);
    assert_eq!(probe.headers()["access-control-allow-origin"], NEW);
    assert_eq!(
        get(&f.auth, "/.well-known/infraternal-move?nonce=xyz")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

/// An invite link for `username`, made by the owner session `token` with its own tap.
async fn invite(auth: &Auth, token: &str, username: &str, now: i64) -> String {
    bind_tap(
        auth,
        token,
        json!({"kind":"people.invite","username":username,"role":"member"}),
        now,
    )
    .await;
    let link = serde_json::to_value(
        auth.create_people_invite(token, username, crate::auth::people::Role::Member, now)
            .await
            .unwrap(),
    )
    .unwrap();
    str_field(&link, "link")
        .split_once("#invite=")
        .unwrap()
        .1
        .to_owned()
}

/// Finish an invite's registration with a new authenticator for `rp_id`, as a browser on
/// `origin` would. Returns the new member's session.
async fn enroll_on(
    auth: &Auth,
    start: &Value,
    origin: &str,
    rp_id: &'static str,
    now: i64,
) -> Result<String> {
    let mut device = Software::new();
    device.rp_id = rp_id;
    let user = str_field(start, "user_id");
    let dek = rand::random::<[u8; 32]>();
    let words = bip39::Mnemonic::generate(bip39::WordCount::Words24)
        .unwrap()
        .to_string();
    auth.registration_finish_with_verifier(
        str_field(start, "ceremony"),
        device.registration(start, origin, true),
        browser_wrap(&device.prf(start), &dek, user, "passkey"),
        Some(browser_wrap(
            &recovery_material(&words, "wrap"),
            &dek,
            user,
            "recovery",
        )),
        Some(recovery_verifier(&words)),
        now,
    )
    .await
}

/// How many passkeys `user` has, whatever their address.
async fn passkeys_of(auth: &Auth, user: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id=?")
        .bind(user)
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// End the open move keeping `keep`, from a new-address session of the owner with its own tap.
async fn end_move(f: &Fixture, keep: server_move::Keep, now: i64) -> Result<Value> {
    let session = tapped_session(
        &f.auth,
        &f.user,
        json!({"kind":"server.move.end","keep":keep.name()}),
        now,
    )
    .await;
    f.auth.move_end(&session, keep, now).await
}

/// A registration that started on the old address cannot finish after the move started: the
/// start drops the ceremony, and one whose finish was already under way is refused, so no
/// old-RP passkey is ever stored as a new-address one (M2).
#[tokio::test]
async fn a_registration_started_before_the_move_cannot_finish_after_it() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let secret = invite(&f.auth, &f.session, "asha", NOW).await;
    let dropped = f
        .auth
        .people_invite_start(&secret, None, NOW)
        .await
        .unwrap();
    let racing = f
        .auth
        .people_invite_start(&secret, None, NOW)
        .await
        .unwrap();
    assert_eq!(
        racing["options"]["publicKey"]["rp"]["id"],
        "auth.example.test"
    );
    // The second finish took its ceremony before the move committed, as a finish that is
    // already validating the authenticator's answer would.
    let id = str_field(&racing, "ceremony").to_owned();
    let taken = f
        .auth
        .pending
        .lock()
        .await
        .registrations
        .remove(&id)
        .unwrap();
    start_move(&f, NOW + 1).await;
    f.auth.pending.lock().await.registrations.insert(id, taken);

    assert!(
        enroll_on(&f.auth, &dropped, ORIGIN, "auth.example.test", NOW + 2)
            .await
            .is_err()
    );
    assert!(matches!(
        enroll_on(&f.auth, &racing, ORIGIN, "auth.example.test", NOW + 2).await,
        Err(Error::Conflict)
    ));
    assert_eq!(passkeys_of(&f.auth, str_field(&racing, "user_id")).await, 0);
}

/// The reverse: a registration that started on the new address cannot finish after the owner
/// moved back, so no new-RP passkey is ever stored as an old-address one.
#[tokio::test]
async fn a_registration_started_on_the_new_address_cannot_finish_after_moving_back() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    let owner = tapped_session(&f.auth, &f.user, json!({"kind":"passkey.add"}), NOW + 1).await;
    let secret = invite(&f.auth, &owner, "asha", NOW + 1).await;
    let dropped = f
        .auth
        .people_invite_start(&secret, None, NOW + 1)
        .await
        .unwrap();
    let racing = f
        .auth
        .people_invite_start(&secret, None, NOW + 1)
        .await
        .unwrap();
    assert_eq!(racing["options"]["publicKey"]["rp"]["id"], NEW_RP);
    let id = str_field(&racing, "ceremony").to_owned();
    let taken = f
        .auth
        .pending
        .lock()
        .await
        .registrations
        .remove(&id)
        .unwrap();
    end_move(&f, server_move::Keep::Old, NOW + 2).await.unwrap();
    f.auth.pending.lock().await.registrations.insert(id, taken);

    assert!(
        enroll_on(&f.auth, &dropped, NEW, NEW_RP, NOW + 3)
            .await
            .is_err()
    );
    assert!(matches!(
        enroll_on(&f.auth, &racing, NEW, NEW_RP, NOW + 3).await,
        Err(Error::Conflict)
    ));
    assert_eq!(passkeys_of(&f.auth, str_field(&racing, "user_id")).await, 0);
}

/// Once the move started, an old-address session authenticates nothing, not even when it is
/// sent with the new `Origin`; it can only start its handoff.
#[tokio::test]
async fn an_old_address_session_authenticates_nothing_on_the_new_origin() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    start_move(&f, NOW).await;
    let before: i64 = sqlx::query_scalar("SELECT expires FROM sessions WHERE token_hash=?")
        .bind(hash(&f.session))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();

    assert!(f.auth.session(&f.session, NOW + 120).await.is_err());
    assert!(f.auth.account_summary(&f.session, NOW).await.is_err());
    assert!(
        f.auth
            .admission_session(&f.session, NOW, ())
            .await
            .unwrap()
            .is_none()
    );
    let mut tx = f.auth.pool.begin().await.unwrap();
    assert!(
        super::sessions::require_live_session_tx(&mut tx, &hash(&f.session), &f.user, NOW)
            .await
            .is_err()
    );
    drop(tx);
    for (action, body) in [
        ("session", json!({})),
        ("account-summary", json!({})),
        ("move-roster", json!({})),
        ("move-end", json!({"keep":"new"})),
    ] {
        let (status, _) = post(&f.auth, action, NEW, &f.session, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{action}");
    }
    // Nothing slid its deadline.
    let after: i64 = sqlx::query_scalar("SELECT expires FROM sessions WHERE token_hash=?")
        .bind(hash(&f.session))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(after, before);
    assert!(f.auth.move_handoff_start(&f.session, NOW + 1).await.is_ok());
}

/// Keeping the new address deletes every old passkey, so the owner who ends the move must
/// already hold a new one; otherwise the end is refused and nothing changes.
#[tokio::test]
async fn keeping_the_new_address_needs_the_owners_new_passkey() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    start_move(&f, NOW).await;
    assert!(matches!(
        end_move(&f, server_move::Keep::New, NOW + 1).await,
        Err(Error::Conflict)
    ));
    assert_eq!(passkeys_of(&f.auth, &f.user).await, 1);
    assert!(f.auth.addresses().previous.is_some());
    // With a new passkey the same end goes through.
    make_new_passkey(&mut f, NOW + 2).await;
    end_move(&f, server_move::Keep::New, NOW + 3).await.unwrap();
    assert_eq!(passkeys_of(&f.auth, &f.user).await, 1);
    assert!(f.auth.addresses().previous.is_none());
}

/// A handoff code belongs to the move it was issued in: after that move ends, a later move
/// cannot be entered with it.
#[tokio::test]
async fn a_handoff_code_dies_with_its_move() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    let handoff = f
        .auth
        .move_handoff_start(&f.session, NOW + 1)
        .await
        .unwrap();
    end_move(&f, server_move::Keep::Old, NOW + 2).await.unwrap();
    // The owner's old session is current again and starts a second move.
    start_move(&f, NOW + 3).await;
    assert!(
        f.auth
            .move_handoff_redeem(str_field(&handoff, "code"), NOW + 4)
            .await
            .is_err()
    );
    assert!(f.auth.move_handoff_start(&f.session, NOW + 4).await.is_ok());
}

/// Two ends at once, one keeping each address: exactly one wins, and the state is that
/// end's, whole.
#[tokio::test]
async fn two_ends_at_once_leave_one_whole_outcome() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    start_move(&f, NOW).await;
    make_new_passkey(&mut f, NOW + 1).await;
    let keep_new = tapped_session(
        &f.auth,
        &f.user,
        json!({"kind":"server.move.end","keep":"new"}),
        NOW + 2,
    )
    .await;
    let keep_old = tapped_session(
        &f.auth,
        &f.user,
        json!({"kind":"server.move.end","keep":"old"}),
        NOW + 2,
    )
    .await;
    let (new, old) = tokio::join!(
        f.auth.move_end(&keep_new, server_move::Keep::New, NOW + 2),
        f.auth.move_end(&keep_old, server_move::Keep::Old, NOW + 2),
    );
    assert_ne!(new.is_ok(), old.is_ok(), "exactly one end wins");
    let addresses = f.auth.addresses();
    assert!(addresses.previous.is_none());
    let stamped: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE rp_id IS NOT NULL")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(stamped, 0);
    assert_eq!(f.auth.current_passkey_count(&f.user).await.unwrap(), 1);
    let state: String = sqlx::query_scalar("SELECT state FROM server_moves")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    if new.is_ok() {
        assert_eq!(&*addresses.primary, NEW);
        assert_eq!(state, "ended");
        assert!(f.auth.session(&f.session, NOW + 3).await.is_err());
    } else {
        assert_eq!(&*addresses.primary, ORIGIN);
        assert_eq!(state, "cancelled");
        assert!(f.auth.session(&f.session, NOW + 3).await.is_ok());
    }
}

/// The move routes are the owner's: a member is refused each one, and their calls spend only
/// their own session's budget, never the owner's.
#[tokio::test]
async fn a_member_is_refused_every_move_action_and_cannot_starve_the_owner() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let secret = invite(&f.auth, &f.session, "asha", NOW).await;
    let start = f
        .auth
        .people_invite_start(&secret, None, NOW)
        .await
        .unwrap();
    let member = enroll_on(&f.auth, &start, ORIGIN, "auth.example.test", NOW)
        .await
        .unwrap();
    // Even a member holding a start tap for the exact address is refused.
    bind_tap(
        &f.auth,
        &member,
        json!({"kind":"server.move.start","address":NEW}),
        NOW,
    )
    .await;
    let app = crate::runtime::test_auth_admission_router(f.auth.clone());
    let source = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 78));
    let send = |token: String, action: &'static str, body: Value| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/auth/{action}"))
                    .header("Origin", ORIGIN)
                    .header("Cookie", format!("__Host-infraternal-session-0-1={token}"))
                    .header("Content-Type", "application/json")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                        source, 5000,
                    )))
                    .extension(crate::runtime::ClientAddress(source))
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    for (action, body) in [
        (
            "move-check",
            json!({"nonce":"0123456789abcdef0123456789abcdef","proof":"00"}),
        ),
        ("move-start", json!({"address": NEW})),
        ("move-roster", json!({})),
        ("move-end", json!({"keep":"new"})),
    ] {
        assert_eq!(
            send(member.clone(), action, body).await,
            StatusCode::UNAUTHORIZED,
            "{action}"
        );
    }
    assert!(f.auth.addresses().previous.is_none());
    // The member spends their whole per-session budget from the owner's own network.
    let mut refused = 0;
    for _ in 0..241 {
        if send(member.clone(), "move-roster", json!({})).await == StatusCode::TOO_MANY_REQUESTS {
            refused += 1;
        }
    }
    assert!(refused > 0, "the member's session lane has a limit");
    assert_eq!(
        send(f.session.clone(), "move-roster", json!({})).await,
        StatusCode::OK
    );
}

/// The browser that starts the move keeps its cookie through the start and the old address's
/// reads, so its handoff can carry it (M4). The start stamps the session with the old address,
/// where a cookie refresh reads it as gone: it must not expire the cookie then.
#[tokio::test]
async fn the_starting_browser_keeps_its_cookie_for_the_handoff() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    bind_tap(
        &f.auth,
        &f.session,
        json!({"kind":"server.move.start","address":NEW}),
        NOW,
    )
    .await;
    // The HTTP layer reads the same clock as the tap above.
    f.auth.set_test_http_time(NOW);
    let app = crate::runtime::test_auth_admission_router(f.auth.clone());
    let source = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 79));
    // Every request comes from the browser on the old address, `ORIGIN`, with its one cookie.
    let send = |action: &'static str, body: Value| {
        let app = app.clone();
        let token = f.session.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/auth/{action}"))
                        .header("Origin", ORIGIN)
                        .header("Cookie", format!("__Host-infraternal-session-0-1={token}"))
                        .header("Content-Type", "application/json")
                        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                            source, 5000,
                        )))
                        .extension(crate::runtime::ClientAddress(source))
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let expired = response
                .headers()
                .get_all(axum::http::header::SET_COOKIE)
                .iter()
                .any(|value| value.to_str().unwrap().contains("Max-Age=0"));
            (response.status(), expired)
        }
    };
    assert_eq!(
        send("move-start", json!({"address": NEW})).await,
        (StatusCode::OK, false)
    );
    assert!(f.auth.addresses().is_previous(Some(ORIGIN)));
    // The old address's page loads: its public reads leave the cookie alone too.
    assert_eq!(send("status", json!({})).await, (StatusCode::OK, false));
    assert_eq!(
        send("move-status", json!({})).await,
        (StatusCode::OK, false)
    );
    // And the handoff, with that cookie, gets its code.
    assert_eq!(
        send("move-handoff-start", json!({})).await.0,
        StatusCode::OK
    );
}

/// Redeeming a handoff sets the moved sign-in's cookie and nothing else: a stale cookie the
/// browser still sends for the new address must not get a refresh or an expiry on that reply,
/// which could undo or shadow the cookie the redeem just set.
#[tokio::test]
async fn the_handoff_reply_sets_only_the_moved_cookie() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    let handoff = f
        .auth
        .move_handoff_start(&f.session, NOW + 1)
        .await
        .unwrap();
    f.auth.set_test_http_time(NOW + 1);
    let source = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 80));
    let response = crate::runtime::test_auth_admission_router(f.auth.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/move-handoff-redeem")
                .header("Origin", NEW)
                // A cookie for the new address that no longer names a live sign-in.
                .header(
                    "Cookie",
                    format!("__Host-infraternal-session-0-1={}", random()),
                )
                .header("Content-Type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                    source, 5000,
                )))
                .extension(crate::runtime::ClientAddress(source))
                .body(Body::from(
                    json!({"token": str_field(&handoff, "code")}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookies: Vec<&str> = response
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(cookies.len(), 1, "{cookies:?}");
    assert!(!cookies[0].contains("Max-Age=0"), "{cookies:?}");
}

/// An API-key client reaching the old address over HTTP/2 sends `:authority`, not `Host`; it
/// still gets the moved notice, signed with its own key.
#[cfg(feature = "remote")]
#[tokio::test]
async fn the_moved_notice_reaches_http2_clients() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    let app = axum::Router::new()
        .route("/v1/x", axum::routing::post(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            f.auth.clone(),
            server_move::moved_to_header,
        ));
    let key = "fixture-move-key-never-print";
    let call = |uri: &'static str, host: Option<&'static str>| {
        let app = app.clone();
        async move {
            let mut request = Request::builder()
                .method("POST")
                .uri(uri)
                .header("Authorization", format!("Bearer {key}"));
            if let Some(host) = host {
                request = request.header("Host", host);
            }
            app.oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .headers()
                .get(server_move::MOVED_TO_HEADER)
                .map(|value| value.to_str().unwrap().to_owned())
        }
    };
    let expected = format!(
        "{NEW}; mac={}",
        server_move::cli_statement(key, ORIGIN, NEW).unwrap()
    );
    // HTTP/2: the address is only in the URI's authority.
    assert_eq!(
        call("https://auth.example.test/v1/x", None).await,
        Some(expected.clone())
    );
    // HTTP/1.1: the `Host` header.
    assert_eq!(
        call("/v1/x", Some("auth.example.test")).await,
        Some(expected)
    );
    // The new address, either way, gets nothing.
    assert_eq!(call("https://new.example.test/v1/x", None).await, None);
    assert_eq!(call("/v1/x", Some("new.example.test")).await, None);
}

/// Reading the roster never pushes the address to machines: the page polls it, and the push
/// retries on its own while the move is open.
#[cfg(feature = "remote")]
#[tokio::test]
async fn reading_the_roster_never_pushes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let pushes = Arc::new(AtomicUsize::new(0));
    let counter = pushes.clone();
    f.auth.on_move(Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    }));
    start_move(&f, NOW).await;
    assert_eq!(pushes.load(Ordering::SeqCst), 1);
    let owner = tapped_session(&f.auth, &f.user, json!({"kind":"passkey.add"}), NOW + 1).await;
    for _ in 0..5 {
        f.auth.move_roster(&owner, NOW + 1).await.unwrap();
    }
    assert_eq!(pushes.load(Ordering::SeqCst), 1);
}

/// A machine's confirmation counts only for the move it was sent for, and the push target is
/// always the committed move with its own address.
#[cfg(feature = "remote")]
#[tokio::test]
async fn a_confirmation_counts_only_for_the_move_it_was_sent_for() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let push = f.auth.move_push();
    let host = uuid::Uuid::from_bytes([7; 16]);
    assert_eq!(
        push.target().await.unwrap(),
        server_move::PushTarget {
            origin: ORIGIN.into(),
            open: None
        }
    );
    let first = str_field(&start_move(&f, NOW).await, "move").to_owned();
    assert_eq!(
        push.target().await.unwrap(),
        server_move::PushTarget {
            origin: NEW.into(),
            open: Some(first.clone())
        }
    );
    push.confirmed(&first, host, NOW).await.unwrap();
    assert!(push.is_confirmed(&first, host).await.unwrap());

    end_move(&f, server_move::Keep::Old, NOW + 1).await.unwrap();
    let second = str_field(&start_move(&f, NOW + 2).await, "move").to_owned();
    // A late answer to the first move's push does not count toward the second.
    push.confirmed(&first, host, NOW + 3).await.unwrap();
    assert!(!push.is_confirmed(&second, host).await.unwrap());
    let roster = f
        .auth
        .move_roster(
            &tapped_session(&f.auth, &f.user, json!({"kind":"passkey.add"}), NOW + 3).await,
            NOW + 3,
        )
        .await
        .unwrap();
    assert_eq!(roster["move"]["id"], second);
    push.confirmed(&second, host, NOW + 4).await.unwrap();
    assert!(push.is_confirmed(&second, host).await.unwrap());
}

/// Insert one more session row for the fixture owner at `now`, as a sign-in would, and return
/// its token. `unlocked` false makes it a pending login.
async fn extra_session(f: &Fixture, device: &str, unlocked: bool, now: i64) -> String {
    let token = random();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &token, &f.user, device, now, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    if !unlocked {
        sqlx::query("UPDATE sessions SET unlocked=0,expires=? WHERE token_hash=?")
            .bind(now + CEREMONY)
            .bind(hash(&token))
            .execute(&f.auth.pool)
            .await
            .unwrap();
    }
    token
}

/// The people list proves its caller with its own query; an old-address session gets nothing.
#[tokio::test]
async fn the_people_list_refuses_an_old_address_session() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    let (status, _) = post(&f.auth, "people-list", ORIGIN, &f.session, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    start_move(&f, NOW).await;
    let (status, _) = post(&f.auth, "people-list", NEW, &f.session, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A signed-in session may skip D113's recovery wait, but an old-address session is not
/// signed in any more, so it waives nothing (M3).
#[tokio::test]
async fn an_old_address_session_waives_no_recovery_wait() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    let (_, ready) = f
        .auth
        .recovery_start_with_session(
            &f.user,
            recovery_verifier(&f.words),
            Some(&f.session),
            NOW + 1,
        )
        .await
        .unwrap();
    assert!(ready >= NOW + 1 + DAY, "the full wait applies: {ready}");
}

/// Ending a Console sign-in needs a live session of the current address.
#[tokio::test]
async fn native_revoke_refuses_an_old_address_session() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    f.auth.set_test_http_time(NOW);
    start_move(&f, NOW).await;
    let console = extra_session(&f, "console", true, NOW).await;
    let id: i64 = sqlx::query_scalar(
        "UPDATE sessions SET native_console=1 WHERE token_hash=? RETURNING login_sequence",
    )
    .bind(hash(&console))
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    let (status, _) = post(
        &f.auth,
        "native-revoke",
        NEW,
        &f.session,
        json!({"id": id.to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(f.auth.session(&console, NOW).await.is_ok());
}

/// The CA administrators' gate reads `sessions` itself; an old-address session is no one.
/// The fixture owner is usually already an administrator (the initial-owner trigger),
/// so the grant is idempotent.
#[cfg(feature = "remote")]
#[tokio::test]
async fn the_ca_gate_refuses_an_old_address_session() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    sqlx::query("INSERT OR IGNORE INTO ca_administrators(user_id,generation,active) VALUES(?,1,1)")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(
        crate::ca_membership::peek_live(&f.auth.pool, &hash(&f.session), NOW)
            .await
            .is_ok()
    );
    start_move(&f, NOW).await;
    assert!(
        crate::ca_membership::peek_live(&f.auth.pool, &hash(&f.session), NOW + 1)
            .await
            .is_err()
    );
}

/// A sign-in left pending on the old address cannot be finished once the move started.
#[tokio::test]
async fn unlock_finish_refuses_an_old_address_pending_sign_in() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let pending = extra_session(&f, "phone", false, NOW).await;
    start_move(&f, NOW).await;
    let transaction = super::sessions::pending_transaction(&pending);
    assert!(
        f.auth
            .unlock_finish(&pending, &transaction, NOW + 1)
            .await
            .is_err()
    );
    let unlocked: bool = sqlx::query_scalar("SELECT unlocked FROM sessions WHERE token_hash=?")
        .bind(hash(&pending))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert!(!unlocked);
}

/// The owner's fixture on a server whose passkeys an earlier build pinned to the parent
/// `example.test` (D416 UI1 before kayg's 2026-12-10 own-address rule; such pins are kept so
/// nobody is locked out), reopened with `Auth::for_server`. Returns it with its pool.
async fn parent_fixture() -> (Fixture, SqlitePool) {
    let pool = SqlitePoolOptions::new()
        .test_before_acquire(false)
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    // The fixed-RP-ID constructor stands in for the earlier build that offered the parent.
    let auth = Auth::new(pool.clone(), "example.test", ORIGIN)
        .await
        .unwrap();
    *auth.key_prune.anchor.lock().unwrap() = (NOW, Instant::now());
    let token = auth.issue_setup_token(NOW).await.unwrap().to_string();
    let start = auth.setup_with_words(&token, "owner", NOW).await.unwrap();
    assert_eq!(start["options"]["publicKey"]["rp"]["id"], "example.test");
    let user = str_field(&start, "user_id").to_owned();
    let words = str_field(&start, "recovery_words").to_owned();
    let mut software = Software::new();
    software.rp_id = "example.test";
    let dek = rand::random::<[u8; 32]>();
    let session = auth
        .registration_finish_with_verifier(
            str_field(&start, "ceremony"),
            software.registration(&start, ORIGIN, true),
            browser_wrap(&software.prf(&start), &dek, &user, "passkey"),
            Some(browser_wrap(
                &recovery_material(&words, "wrap"),
                &dek,
                &user,
                "recovery",
            )),
            Some(recovery_verifier(&words)),
            NOW,
        )
        .await
        .unwrap();
    auth.finish_setup_for_test(&user, NOW).await.unwrap();
    sqlx::query("UPDATE server_settings SET passkey_rp_id='example.test' WHERE id=1")
        .execute(&pool)
        .await
        .unwrap();
    let auth = Auth::for_server(pool.clone(), ORIGIN, None).await.unwrap();
    *auth.key_prune.anchor.lock().unwrap() = (NOW, Instant::now());
    assert_eq!(auth.passkey_domain(), "example.test");
    let fixture = Fixture {
        auth,
        software,
        user,
        session,
        words,
        dek,
    };
    (fixture, pool)
}

/// A registration racing a move on a server whose passkeys belong to a parent domain: the
/// finish is refused and stores nothing, the move takes the pin to the new host and records
/// the parent as the old passkeys' RP ID, so the old passkey still signs in on the new origin,
/// a restart in the window rebuilds both addresses, and moving back restores the parent pin
/// (#580 review finding 3, D478).
#[tokio::test]
async fn a_registration_racing_a_move_from_a_parent_domain_leaves_one_consistent_pin() {
    let _guard = SERIAL.lock().await;
    let (mut f, pool) = parent_fixture().await;
    let secret = invite(&f.auth, &f.session, "asha", NOW).await;
    let racing = f
        .auth
        .people_invite_start(&secret, None, NOW)
        .await
        .unwrap();
    assert_eq!(racing["options"]["publicKey"]["rp"]["id"], "example.test");
    assert!(racing.get("fallback_options").is_none());
    // The finish took its ceremony before the move committed.
    let id = str_field(&racing, "ceremony").to_owned();
    let taken = f
        .auth
        .pending
        .lock()
        .await
        .registrations
        .remove(&id)
        .unwrap();
    start_move(&f, NOW + 1).await;
    f.auth.pending.lock().await.registrations.insert(id, taken);
    assert!(matches!(
        enroll_on(&f.auth, &racing, ORIGIN, "example.test", NOW + 2).await,
        Err(Error::Conflict)
    ));
    assert_eq!(passkeys_of(&f.auth, str_field(&racing, "user_id")).await, 0);

    // The pin follows the current address; the parent stays the old passkeys' RP ID.
    assert_eq!(stored_pin(&pool).await.as_deref(), Some(NEW_RP));
    assert_eq!(
        &*f.auth.addresses().previous.as_ref().unwrap().rp_id,
        "example.test"
    );
    // The old (parent) passkey signs in on the new origin and adds the new-address passkey,
    // which the pin accepts.
    make_new_passkey(&mut f, NOW + 3).await;

    let during = Auth::for_server(pool.clone(), ORIGIN, None).await.unwrap();
    {
        let addresses = during.addresses();
        assert_eq!(&*addresses.primary, NEW);
        assert_eq!(&*addresses.rp_id, NEW_RP);
        assert_eq!(&*addresses.previous.as_ref().unwrap().rp_id, "example.test");
    }

    end_move(&f, server_move::Keep::Old, NOW + 4).await.unwrap();
    assert_eq!(stored_pin(&pool).await.as_deref(), Some("example.test"));
    let back = Auth::for_server(pool.clone(), ORIGIN, None).await.unwrap();
    assert_eq!(back.passkey_domain(), "example.test");
    let start = back.login_start(&f.user, NOW + 5).await.unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    back.login_finish(str_field(&start, "ceremony"), proof, "phone", NOW + 5)
        .await
        .unwrap();
}

/// After a move from a parent-domain server kept the new address, the pin is the new host,
/// and a service still configured with the old origin (and its old `--passkey-domain`) starts
/// on the new address instead of refusing the pin.
#[tokio::test]
async fn keeping_the_new_address_moves_the_pin_and_starts_from_the_old_configuration() {
    let _guard = SERIAL.lock().await;
    let (mut f, pool) = parent_fixture().await;
    start_move(&f, NOW).await;
    make_new_passkey(&mut f, NOW + 1).await;
    end_move(&f, server_move::Keep::New, NOW + 2).await.unwrap();
    assert_eq!(stored_pin(&pool).await.as_deref(), Some(NEW_RP));
    for (configured, named) in [(ORIGIN, Some("example.test")), (ORIGIN, None), (NEW, None)] {
        let again = Auth::for_server(pool.clone(), configured, named)
            .await
            .unwrap();
        assert_eq!(&*again.origin(), NEW, "{configured}");
        assert_eq!(again.passkey_domain(), NEW_RP);
    }
}

/// A move recorded before `previous_rp_id` existed falls back to the old host as the old RP
/// ID, which is what every server used then.
#[tokio::test]
async fn a_move_recorded_before_the_old_rp_id_column_uses_the_old_host() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    sqlx::query("UPDATE server_moves SET previous_rp_id=NULL")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let again = Auth::new(f.auth.pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();
    assert_eq!(
        &*again.addresses().previous.as_ref().unwrap().rp_id,
        "auth.example.test"
    );
}

/// A live socket's authority over `token`, as the socket's proof lease holds it between store
/// reads, with the embedded host's far end kept open. Used by the #1042 tests below.
async fn live_lease(
    auth: &Auth,
    user: &str,
    token: &str,
) -> (
    crate::websocket::WebSocketState,
    crate::websocket::probe_authority::Lease,
    UnixStream,
) {
    let (socket, peer) = UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        auth.clone(),
        auth.pool.clone(),
        EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap();
    let lease = crate::websocket::probe_authority::Lease::new(&state, user, token)
        .await
        .unwrap();
    (state, lease, peer)
}

/// Whether the socket still trusts `token`: its lease runs a step, or polls it at all. The lease
/// re-reads the store only when the revocation channel says so (or at expiry, far away here),
/// so a session end that is never published is trusted until the next store read.
async fn still_trusted(
    state: &crate::websocket::WebSocketState,
    lease: &mut crate::websocket::probe_authority::Lease,
    user: &str,
    token: &str,
) -> bool {
    let mut polled = false;
    let result = lease
        .run(state, user, token, async {
            polled = true;
            Ok(())
        })
        .await;
    result.is_ok() || polled
}

/// A second person with a live session at `now`, as (account, session).
async fn member_with_session(f: &Fixture, now: i64) -> (String, String) {
    let member = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,'member',0,'unused','member','Member')")
        .bind(&member)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let session = random();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &session, &member, "member", now, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (member, session)
}

/// The start stamps every current session with the old address, which takes it out of
/// authority. A live socket of any account must hear that from the revocation channel, not at
/// its next store read (#1042). Before the fix both sockets kept running steps.
#[tokio::test]
async fn the_start_wakes_every_live_socket_of_every_account() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let (member, member_session) = member_with_session(&f, NOW).await;
    let (state, mut owner, _owner_host) = live_lease(&f.auth, &f.user, &f.session).await;
    let (_, mut other, _other_host) = live_lease(&f.auth, &member, &member_session).await;
    // Control: nothing has ended yet, so both sockets run their steps.
    assert!(still_trusted(&state, &mut owner, &f.user, &f.session).await);
    assert!(still_trusted(&state, &mut other, &member, &member_session).await);
    start_move(&f, NOW).await;
    assert!(!still_trusted(&state, &mut owner, &f.user, &f.session).await);
    assert!(!still_trusted(&state, &mut other, &member, &member_session).await);
}

/// Moving back deletes every session of the new address. A live socket on one must hear it
/// from the revocation channel (#1042). Before the fix it kept running steps.
#[tokio::test]
async fn moving_back_wakes_the_new_address_sockets() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    start_move(&f, NOW).await;
    let (session, _) = make_new_passkey(&mut f, NOW + 1).await;
    let (state, mut lease, _host) = live_lease(&f.auth, &f.user, &session).await;
    // Control: nothing has ended yet, so the socket runs its step.
    assert!(still_trusted(&state, &mut lease, &f.user, &session).await);
    end_move(&f, server_move::Keep::Old, NOW + 2).await.unwrap();
    assert!(!still_trusted(&state, &mut lease, &f.user, &session).await);
}

/// Keeping the new address, a handoff and the service's move back delete sessions too. The
/// first two delete only stamped sessions, which back no socket; they publish anyway, so the
/// rule "every session delete publishes after its commit" has no exceptions (#1042).
#[tokio::test]
async fn every_other_move_end_publishes_after_its_commit() {
    let _guard = SERIAL.lock().await;
    let mut f = fixture().await;
    start_move(&f, NOW).await;

    let handoff = f
        .auth
        .move_handoff_start(&f.session, NOW + 1)
        .await
        .unwrap();
    let mut events = f.auth.revocation_events(&f.user);
    f.auth
        .move_handoff_redeem(str_field(&handoff, "code"), NOW + 1)
        .await
        .unwrap();
    assert!(events.has_changed().unwrap());
    assert_eq!(*events.borrow_and_update(), Some(hash(&f.session)));

    make_new_passkey(&mut f, NOW + 2).await;
    assert!(!events.has_changed().unwrap());
    end_move(&f, server_move::Keep::New, NOW + 3).await.unwrap();
    assert!(events.has_changed().unwrap());
}

/// The service's move back at startup deletes the new address's sessions and publishes after
/// its commit, like the owner's (#1042).
#[tokio::test]
async fn the_service_move_back_publishes_after_its_commit() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    let events = f.auth.revocation_events(&f.user);
    assert!(f.auth.cancel_open_move_at_start(NOW + 1).await.unwrap());
    assert!(events.has_changed().unwrap());
}

/// How long [`drop_after_publish`] waits for one step before it fails by name. A fixed bound,
/// far above a normal step and not derived from any product constant: a change that stops the
/// publish or never finishes the unit must show as this test FAILED, not as a hung run that
/// also holds `SERIAL` and stalls every other move test (#1042, r4 mutants).
const STEP_LIMIT: Duration = Duration::from_secs(30);

/// Drive `request` (a move start or end) until its commit has published, then drop it while
/// the rest of its unit waits on the handoff codes, which this holds. Then check that the
/// address lock is still held by that unit, let it finish (with the remote feature, until the
/// move hook has run), and return how often the move hook was told (#1042).
async fn drop_after_publish<T>(f: &Fixture, request: impl Future<Output = T>) -> usize {
    let told = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // The unit releases the address lock just before it tells the hook, so taking the lock does
    // not prove the hook ran: the hook also signals this, and the test waits for it.
    #[cfg(feature = "remote")]
    let hook_ran = Arc::new(tokio::sync::Notify::new());
    #[cfg(feature = "remote")]
    {
        let (told, hook_ran) = (told.clone(), hook_ran.clone());
        f.auth.on_move(Arc::new(move || {
            told.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            hook_ran.notify_one();
        }));
    }
    let mut events = f.auth.revocation_events(&f.user);
    let handoffs = f.auth.move_handoffs.lock().await;
    let mut request = Box::pin(request);
    let published = tokio::time::timeout(STEP_LIMIT, async {
        tokio::select! {
            biased;
            _ = &mut request => panic!("the move finished while the test held the handoff codes"),
            changed = events.changed() => changed.unwrap(),
        }
    })
    .await;
    assert!(
        published.is_ok(),
        "the move published no session end within {STEP_LIMIT:?}"
    );
    drop(request);
    assert!(
        f.auth.address_change.try_write().is_err(),
        "a dropped move released the address lock before its addresses were settled"
    );
    drop(handoffs);
    let settled = tokio::time::timeout(STEP_LIMIT, f.auth.address_change.write()).await;
    assert!(
        settled.is_ok(),
        "the dropped move did not finish its unit within {STEP_LIMIT:?}"
    );
    drop(settled);
    #[cfg(feature = "remote")]
    {
        let heard = tokio::time::timeout(STEP_LIMIT, hook_ran.notified()).await;
        assert!(
            heard.is_ok(),
            "the dropped move did not tell the move hook within {STEP_LIMIT:?}"
        );
    }
    told.load(std::sync::atomic::Ordering::SeqCst)
}

/// The addresses in memory are the ones a fresh start reads from the store.
async fn memory_matches_store(f: &Fixture) {
    let stored = Auth::new(f.auth.pool.clone(), "auth.example.test", ORIGIN)
        .await
        .unwrap();
    assert_eq!(f.auth.origin(), stored.origin());
    assert_eq!(
        f.auth
            .addresses()
            .previous
            .as_ref()
            .map(|p| p.origin.clone()),
        stored
            .addresses()
            .previous
            .as_ref()
            .map(|p| p.origin.clone())
    );
}

/// A move start whose request is dropped after its commit still switches the addresses in
/// memory and tells the move hook before it lets a passkey finish run (#1042 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_move_start_still_settles_its_addresses() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    let told = drop_after_publish(&f, start_move(&f, NOW)).await;
    assert_eq!(&*f.auth.origin(), NEW);
    memory_matches_store(&f).await;
    assert_eq!(told, usize::from(cfg!(feature = "remote")));
}

/// The same for an end: moving back with the request dropped after the commit leaves memory
/// on the old address, like the store (#1042 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_move_end_still_settles_its_addresses() {
    let _guard = SERIAL.lock().await;
    let f = fixture().await;
    start_move(&f, NOW).await;
    let told = drop_after_publish(&f, end_move(&f, server_move::Keep::Old, NOW + 1)).await;
    assert_eq!(&*f.auth.origin(), ORIGIN);
    assert!(f.auth.addresses().previous.is_none());
    memory_matches_store(&f).await;
    assert_eq!(told, usize::from(cfg!(feature = "remote")));
}

/// The p50 and the largest of `samples`, which it sorts.
fn p50_and_max(samples: &mut [Duration]) -> (Duration, Duration) {
    samples.sort_unstable();
    (samples[samples.len() / 2], samples[samples.len() - 1])
}

/// What a move start's wake-up costs at the server's socket ceiling (#1042, orch r2 ruling).
///
/// The start publishes to every subscribed account (`publish_all`). This measures, on a disk
/// database like production's (WAL, the D379 read pool):
/// 1. `publish_all` alone over 256 subscribed accounts (`MAX_CONNECTIONS` is 256 sockets);
/// 2. the drain: 256 live leases, one per account, each re-reading its authority after the
///    start, through the `AUTHORITY_READS` places they share (time from the start's return
///    to each lease's refusal);
/// 3. how long an ordinary authority read waits behind that drain: a browser signed in on the
///    new address asks for authority while the 256 re-reads are queued ahead of it, the worst
///    place in the queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement only; run with --ignored --nocapture on build-std or a perf VM"]
async fn move_start_wake_measurement() {
    const ACCOUNTS: usize = 256;
    const PUBLISHES: usize = 1000;
    let _guard = SERIAL.lock_for_measurement().await;
    std::fs::create_dir_all("target/l1042-probes").unwrap();
    let path = std::path::absolute("target/l1042-probes")
        .unwrap()
        .join(format!("wake-{}.sqlite", uuid::Uuid::new_v4()));
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_secs(10)),
        )
        .await
        .unwrap();
    let (auth, token) = empty_with_pool(pool).await;
    let f = fixture_with_auth(auth, token).await;
    assert!(
        f.auth.sessions_on_pool(),
        "the measurement needs the D379 read pool"
    );

    // 1. publish_all alone.
    let subscribed: Vec<_> = (0..ACCOUNTS)
        .map(|index| f.auth.revocation_events(&format!("measure-{index}")))
        .collect();
    let mut publishes = Vec::with_capacity(PUBLISHES);
    for _ in 0..PUBLISHES {
        let began = Instant::now();
        f.auth.revocations.publish_all();
        publishes.push(began.elapsed());
    }
    assert!(
        subscribed
            .iter()
            .all(|events| events.has_changed().unwrap())
    );
    drop(subscribed);
    let (publish_p50, publish_max) = p50_and_max(&mut publishes);

    // 2. 256 accounts, each with one live lease.
    let mut accounts = vec![(f.user.clone(), f.session.clone())];
    for index in 1..ACCOUNTS {
        let user = uuid::Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,'m',0,'unused',?,'M')")
            .bind(&user)
            .bind(format!("measure{index}"))
            .execute(&f.auth.pool)
            .await
            .unwrap();
        let session = random();
        let mut tx = f.auth.pool.begin().await.unwrap();
        insert_session(&mut tx, &session, &user, "measure", NOW, None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        accounts.push((user, session));
    }
    let (socket, _host) = UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap();
    let mut leases = Vec::with_capacity(ACCOUNTS);
    for (user, session) in &accounts {
        leases.push(
            crate::websocket::probe_authority::Lease::new(&state, user, session)
                .await
                .unwrap(),
        );
    }
    start_move(&f, NOW).await;
    // A browser that signs in on the new address right after the start.
    let fresh = random();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(&mut tx, &fresh, &f.user, "fresh", NOW, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // 3. The drain and the ordinary read queued behind it. `join!` polls the drain first, so
    // all 256 re-reads take their places in the semaphore's queue before the ordinary read.
    let state = &state;
    let began = Instant::now();
    let drain = futures_util::future::join_all(leases.iter_mut().zip(&accounts).map(
        |(lease, (user, session))| async move {
            let result = lease.run(state, user, session, async { Ok(()) }).await;
            assert!(result.is_err(), "a stamped session must be refused");
            began.elapsed()
        },
    ));
    let ordinary = async {
        let asked = Instant::now();
        crate::websocket::probe_authority::Lease::new(state, &f.user, &fresh)
            .await
            .unwrap();
        asked.elapsed()
    };
    let (mut drained, waited) = tokio::join!(drain, ordinary);
    let (drain_p50, drain_max) = p50_and_max(&mut drained);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!(
        "move_start_wake publish_all accounts={ACCOUNTS} n={PUBLISHES} p50_us={} max_us={}",
        publish_p50.as_micros(),
        publish_max.as_micros()
    );
    println!(
        "move_start_wake drain leases={ACCOUNTS} authority_reads_places=4 p50_us={} max_us={}",
        drain_p50.as_micros(),
        drain_max.as_micros()
    );
    println!(
        "move_start_wake ordinary_read_behind_drain wait_us={} arch={} load={}",
        waited.as_micros(),
        std::env::consts::ARCH,
        load.trim()
    );
    f.auth.pool.close().await;
    f.auth.close_database().await;
    let _ = std::fs::remove_file(&path);
}
