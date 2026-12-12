//! The setup token is spent only when setup finishes (#801, D26 as amended by kayg on
//! 2026-12-12; `setup.rs`). These tests cover the pending setup account the registration makes:
//! the token stays live and nobody is the owner, the account cannot sign in, its session
//! reaches nothing an anonymous caller could not except the setup's own routes, and a new token,
//! an expired token, a second registration or a restart removes it. The finish itself (with a
//! real roster genesis) is tested in `roster_genesis_tests.rs`.

use super::*;
use crate::auth::setup::SETUP_TOKEN_LIFE;

/// What the pending session may reach beyond an anonymous caller: the setup's own reads.
const SETUP_ROUTES: [&str; 2] = ["roster", "wraps"];

/// Register a pending setup account named `name` with `token` at `now`. Returns its account ID,
/// its enrollment session and the authenticator that holds its passkey.
async fn register_pending(
    auth: &Auth,
    token: &str,
    name: &str,
    now: i64,
) -> (String, String, Software) {
    let start = auth.legacy_setup(token, name, now).await.unwrap();
    let user = str_field(&start, "user_id").to_owned();
    let software = Software::new();
    let dek = rand::random::<[u8; 32]>();
    let session = auth
        .registration_finish(
            str_field(&start, "ceremony"),
            software.registration(&start, ORIGIN, true),
            browser_wrap(&software.prf(&start), &dek, &user, "passkey"),
            Some(browser_wrap(
                &recovery_ikm(str_field(&start, "recovery_words")),
                &dek,
                &user,
                "recovery",
            )),
            now,
        )
        .await
        .unwrap();
    (user, session, software)
}

/// How many rows `table` holds for `user` (by its `user_id` column, or `id` for `users`).
async fn rows(auth: &Auth, table: &str, user: &str) -> i64 {
    let column = if table == "users" { "id" } else { "user_id" };
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE {column}=?"))
        .bind(user)
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// Whether the setup token row is still stored.
async fn token_stored(auth: &Auth) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM setup WHERE singleton=1)")
        .fetch_one(&auth.pool)
        .await
        .unwrap()
}

/// Every trace of `user`'s pending account is gone.
async fn assert_purged(auth: &Auth, user: &str) {
    for table in ["users", "passkeys", "wraps", "sessions", "setup_pending"] {
        assert_eq!(rows(auth, table, user).await, 0, "{table}");
    }
}

/// kayg: "it should not be able to use up a token and then also not finish the onboarding."
/// The registration makes a plain, pending account and leaves the token live: nobody is the
/// owner, the setup is still required, the token still checks, and the account's session reaches
/// only the setup's own routes. The finish (here without a genesis) spends the token and makes
/// the owner in one step.
#[tokio::test]
async fn the_setup_registration_leaves_the_token_live_and_no_owner() {
    let (auth, token) = empty().await;
    let (user, session, _) = register_pending(&auth, &token, "owner", NOW).await;
    assert!(token_stored(&auth).await);
    auth.setup_check(&token, NOW).await.unwrap();
    assert!(auth.setup_required().await.unwrap());
    let (owner, admin): (i64, i64) = sqlx::query_as("SELECT owner,admin FROM users WHERE id=?")
        .bind(&user)
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!((owner, admin), (0, 0));
    assert_eq!(rows(&auth, "setup_pending", &user).await, 1);
    let defaults: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_rules WHERE subject=?")
        .bind(&user)
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(defaults, 0, "no owner defaults yet");
    assert!(matches!(
        auth.session(&session, NOW).await,
        Err(Error::Denied)
    ));
    let caller = auth.setup_caller(&session, NOW).await.unwrap();
    assert!(caller.pending && caller.may_sign_genesis);
    assert_eq!(caller.user_id, user);

    auth.finish_setup_for_test(&user, NOW).await.unwrap();
    assert!(!token_stored(&auth).await);
    assert!(!auth.setup_required().await.unwrap());
    assert_eq!(rows(&auth, "setup_pending", &user).await, 0);
    assert_eq!(rows(&auth, "ca_administrators", &user).await, 1);
    let defaults: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_rules WHERE subject=?")
        .bind(&user)
        .fetch_one(&auth.pool)
        .await
        .unwrap();
    assert_eq!(defaults, 1, "the owner's defaults come with the owner");
    assert!(auth.session(&session, NOW).await.unwrap().owner);
}

/// The pending account cannot sign in, by name or by a discoverable passkey: the refusal is
/// `SetupUnfinished`, which the page turns into "Setup didn't finish. Run the setup command
/// again at the server's console."
#[tokio::test]
async fn a_pending_account_cannot_sign_in() {
    let (auth, token) = empty().await;
    let (user, _, mut software) = register_pending(&auth, &token, "owner", NOW).await;
    let start = auth.login_start(&user, NOW).await.unwrap();
    let proof = software.login(&start, ORIGIN, true);
    assert!(matches!(
        auth.login_finish(str_field(&start, "ceremony"), proof, "phone", NOW)
            .await,
        Err(Error::SetupUnfinished)
    ));
    let start = auth.discoverable_login_start(NOW).await.unwrap();
    let mut proof = software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] = json!(B64.encode(Uuid::parse_str(&user).unwrap().as_bytes()));
    assert!(matches!(
        auth.login_finish(str_field(&start, "ceremony"), proof, "phone", NOW)
            .await,
        Err(Error::SetupUnfinished)
    ));
    assert_eq!(
        rows(&auth, "sessions", &user).await,
        1,
        "only the enrollment session, never a signed-in one"
    );
}

/// Every action name `execute` in `http.rs` dispatches on, read from its source so a new route
/// is covered without editing this test.
fn dispatched_actions() -> Vec<String> {
    let source = include_str!("http.rs");
    let body = source
        .split_once("async fn execute(")
        .expect("the dispatch function")
        .1;
    let body = body.split_once("\n}\n").expect("its end").0;
    let mut actions = Vec::new();
    for line in body.lines() {
        let line = line.trim_start();
        let line = line.strip_prefix("| ").unwrap_or(line);
        if !line.starts_with('"') {
            continue;
        }
        // An arm line: `"a" =>`, `"a" | "b" =>`, or `"a"` / `| "b"` continuing a multi-line arm.
        let arm = line.split("=>").next().unwrap_or("");
        for name in arm.split('|') {
            let name = name.trim().trim_matches('"');
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                actions.push(name.to_owned());
            }
        }
    }
    actions.sort();
    actions.dedup();
    actions
}

/// Programmatic check over every action the auth API dispatches: the pending account's session
/// gets a success from no route an anonymous caller does not, except the setup's own reads
/// (`roster`, and `wraps` for its own envelopes). People, keys, devices, moves, security settings and every other admin route answer
/// it as they answer no session at all.
#[tokio::test]
async fn a_pending_session_reaches_nothing_beyond_the_setup_routes() {
    let (auth, token) = empty().await;
    let app = router(auth.clone());
    let (_, cookie) = register_pending_over_http(&app, &token).await;
    let actions = dispatched_actions();
    for known in [
        "session",
        "people-invite",
        "wraps",
        "roster",
        "security-settings",
        "api-list",
    ] {
        assert!(
            actions.iter().any(|action| action == known),
            "the action list read from http.rs misses {known}: {actions:?}"
        );
    }
    assert!(actions.len() > 50, "{actions:?}");
    let mut granted = Vec::new();
    for action in &actions {
        // Sign-out ends the session under test, and the test-only finish would end the setup.
        if matches!(action.as_str(), "logout" | "test-finish-setup") {
            continue;
        }
        auth.ingress.lock().await.clear_for_test();
        let (anonymous, _, _) = http_post_json(&app, action, json!({})).await;
        auth.ingress.lock().await.clear_for_test();
        let (pending, _, _) = http_post_json_with_cookie(&app, action, json!({}), &cookie).await;
        if pending.is_success() && !anonymous.is_success() {
            granted.push(action.clone());
        }
    }
    granted.retain(|action| !SETUP_ROUTES.contains(&action.as_str()));
    assert!(
        granted.is_empty(),
        "the pending session reached {granted:?}"
    );
    // The session itself still works for the setup's own read, and nothing was spent.
    auth.ingress.lock().await.clear_for_test();
    let (status, headers, page) =
        http_post_json_with_cookie(&app, "roster", json!({}), &cookie).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(page["available"], false);
    // Its cookie is kept, not retired, by the setup's own calls.
    assert!(
        headers
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .all(|value| !value.to_str().unwrap_or("").contains("Max-Age=0")),
        "the pending session's cookie was retired"
    );
    assert!(auth.setup_required().await.unwrap());
    assert!(token_stored(&auth).await);
}

/// A token past its 30 minutes leaves the pending account with nothing: its session reaches no
/// setup route, and the next token removes the account, its passkey, wraps and session. The new
/// token works for a fresh registration that may take the same name.
#[tokio::test]
async fn expiry_purges_the_pending_account_and_a_new_token_works() {
    let (auth, token) = empty().await;
    let (user, session, _) = register_pending(&auth, &token, "owner", NOW).await;
    let later = NOW + SETUP_TOKEN_LIFE;
    assert!(
        auth.setup_check(&token, later).await.is_err(),
        "30 minutes, then gone"
    );
    assert!(matches!(
        auth.setup_caller(&session, later).await,
        Err(Error::Denied)
    ));
    let fresh = auth.issue_setup_token(later).await.unwrap();
    assert_purged(&auth, &user).await;
    let (again, _, _) = register_pending(&auth, &fresh, "owner", later).await;
    auth.finish_setup_for_test(&again, later).await.unwrap();
    assert!(!auth.setup_required().await.unwrap());
}

/// A new token within the old one's life also removes the pending account of the old one.
#[tokio::test]
async fn a_new_token_removes_the_pending_account() {
    let (auth, token) = empty().await;
    let (user, _, _) = register_pending(&auth, &token, "owner", NOW).await;
    auth.issue_setup_token(NOW + 1).await.unwrap();
    assert_purged(&auth, &user).await;
}

/// A second registration with the live token replaces the pending account: the first account's
/// rows are gone, including a roster signer wrap it saved, and the second may reuse its name.
#[tokio::test]
async fn a_second_registration_replaces_the_pending_account() {
    let (auth, token) = empty().await;
    let (first, _, _) = register_pending(&auth, &token, "owner", NOW).await;
    sqlx::query("INSERT INTO wraps(user_id,kind,key_id,blob) VALUES (?,'roster_signer','k','{}')")
        .bind(&first)
        .execute(&auth.pool)
        .await
        .unwrap();
    let (second, session, _) = register_pending(&auth, &token, "owner", NOW + 1).await;
    assert_purged(&auth, &first).await;
    assert_eq!(rows(&auth, "setup_pending", &second).await, 1);
    assert!(auth.setup_caller(&session, NOW + 1).await.unwrap().pending);
    assert!(token_stored(&auth).await);
}

/// A server start forgets the token and removes the pending account with it.
#[tokio::test]
async fn a_restart_removes_the_pending_account() {
    let (auth, token) = empty().await;
    let (user, _, _) = register_pending(&auth, &token, "owner", NOW).await;
    auth.reset_setup_on_start().await.unwrap();
    assert!(!token_stored(&auth).await);
    assert_purged(&auth, &user).await;
    assert!(auth.setup_required().await.unwrap());
}

/// The token lives 30 minutes.
#[tokio::test]
async fn a_setup_token_lives_thirty_minutes() {
    let (auth, token) = empty().await;
    auth.setup_check(&token, NOW + SETUP_TOKEN_LIFE - 1)
        .await
        .unwrap();
    assert!(
        auth.setup_check(&token, NOW + SETUP_TOKEN_LIFE)
            .await
            .is_err()
    );
    assert_eq!(SETUP_TOKEN_LIFE, 30 * 60);
}
