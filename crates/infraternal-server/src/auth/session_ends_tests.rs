//! The session-end publisher (`session_ends.rs`, #1042): it publishes only after a commit that
//! succeeded, and a repeated account carries no session hint.
//!
//! The per-path tests live next to their paths: the move's in `server_move_tests.rs`, the
//! setup purge's in `setup_pending_tests.rs`.
use super::*;

/// A commit that fails publishes nothing and reports the failure. Publishing first would wake
/// sockets that then re-read a row that is still there, and keep trusting it.
#[tokio::test]
async fn a_failed_commit_publishes_no_session_end() {
    let f = fixture().await;
    let events = f.auth.revocation_events(&f.user);
    // A deferred reference fails at COMMIT, after every statement has run.
    sqlx::query("CREATE TABLE session_ends_probe(token_hash TEXT REFERENCES sessions(token_hash) DEFERRABLE INITIALLY DEFERRED)")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let mut tx = f.auth.pool.begin().await.unwrap();
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(hash(&f.session))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO session_ends_probe VALUES(?)")
        .bind(hash(&f.session))
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut ends = SessionEnds::new();
    ends.session(f.user.clone(), hash(&f.session));
    assert!(f.auth.commit_session_ends(tx, ends).await.is_err());
    assert!(!events.has_changed().unwrap());
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
}

/// A committed end publishes its hint; two sessions of one account publish none, because the
/// hint could name either and a socket must not skip its re-read for the other one.
#[tokio::test]
async fn a_committed_end_publishes_and_a_second_session_drops_the_hint() {
    let f = fixture().await;
    let mut events = f.auth.revocation_events(&f.user);
    let other = f.auth.revocation_events("other-account");
    let tx = f.auth.pool.begin().await.unwrap();
    let mut ends = SessionEnds::new();
    ends.session(f.user.clone(), "first".to_owned());
    f.auth.commit_session_ends(tx, ends).await.unwrap();
    assert!(events.has_changed().unwrap());
    assert_eq!(*events.borrow_and_update(), Some("first".to_owned()));
    assert!(!other.has_changed().unwrap());

    let tx = f.auth.pool.begin().await.unwrap();
    let mut ends = SessionEnds::new();
    ends.session(f.user.clone(), "first".to_owned());
    ends.session(f.user.clone(), "second".to_owned());
    f.auth.commit_session_ends(tx, ends).await.unwrap();
    assert!(events.has_changed().unwrap());
    assert_eq!(*events.borrow_and_update(), None);
    assert!(!other.has_changed().unwrap());
}

/// Nothing recorded, nothing published: an ordinary registration commits through the same
/// helper and must not wake anyone.
#[tokio::test]
async fn an_empty_end_publishes_nothing() {
    let f = fixture().await;
    let events = f.auth.revocation_events(&f.user);
    let tx = f.auth.pool.begin().await.unwrap();
    f.auth
        .commit_session_ends(tx, SessionEnds::new())
        .await
        .unwrap();
    assert!(!events.has_changed().unwrap());
}
