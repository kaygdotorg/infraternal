//! A sign-in that ended is refused and its watchers wake; a permission the node
//! admitted can be resumed, and only that one, until its sign-in ends.
use super::*;
use infraternal_plugin_remote::node_permission::{Grant, Scope, Subject};

/// A permission of a fresh person for a fresh session, under `sign_in`.
fn permission(sign_in: Option<Uuid>) -> Permission {
    let permission = Permission::new(
        Subject::Person(Uuid::new_v4()),
        Uuid::new_v4(),
        Grant::TerminalAttach {
            session: Uuid::new_v4(),
        },
        vec![Scope::Read],
        [7; 32],
        100,
        200,
    );
    match sign_in {
        Some(id) => permission.under_sign_in(id),
        None => permission,
    }
}

/// Ending a sign-in wakes its watchers, is remembered and can be repeated; ending
/// one terminal wakes only that terminal's watchers.
#[tokio::test]
async fn an_ended_sign_in_wakes_its_watchers_and_is_remembered() {
    let sign_in = Uuid::new_v4();
    let (kept, ended_session) = (Uuid::new_v4(), Uuid::new_v4());
    let mut whole = watch(sign_in, Some(kept)).expect("a live sign-in");
    let mut one = watch(sign_in, Some(ended_session)).expect("a live terminal");
    assert!(!ended(sign_in, None));
    // One terminal of the sign-in ends: only its watcher wakes.
    end(sign_in, Some(ended_session)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), one.ended())
        .await
        .expect("the ended terminal's watcher woke");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), whole.ended())
            .await
            .is_err(),
        "the other terminal of the sign-in keeps running"
    );
    assert!(ended(sign_in, Some(ended_session)));
    assert!(!ended(sign_in, Some(kept)));
    // The whole sign-in ends: the remaining watcher wakes.
    end(sign_in, None).unwrap();
    tokio::time::timeout(Duration::from_secs(5), whole.ended())
        .await
        .expect("the sign-in's watcher woke");
    assert!(ended(sign_in, Some(kept)));
    end(sign_in, None).unwrap();
    assert!(
        watch(sign_in, Some(kept)).is_none(),
        "nothing watches an ended sign-in"
    );
    // Another sign-in is unaffected.
    let other = Uuid::new_v4();
    assert!(!ended(other, None));
    assert!(watch(other, None).is_some());
}

/// Only an admitted permission resumes, only with its own key, and not once its
/// sign-in ended.
#[test]
fn only_an_admitted_permission_resumes_until_its_sign_in_ends() {
    let resumable = Resumable::default();
    let sign_in = Uuid::new_v4();
    let admitted = permission(Some(sign_in));
    assert!(!resumable.may_resume(&admitted), "never admitted");
    resumable.admitted(&admitted);
    assert!(resumable.may_resume(&admitted));
    let mut other_key = admitted.clone();
    other_key.client_key = [8; 32];
    assert!(!resumable.may_resume(&other_key));
    assert!(
        !resumable.may_resume(&permission(Some(sign_in))),
        "another id"
    );
    end(sign_in, None).unwrap();
    assert!(!resumable.may_resume(&admitted), "signed out");
    // A permission that names no sign-in resumes until the list forgets it.
    let free = permission(None);
    resumable.admitted(&free);
    assert!(resumable.may_resume(&free));
}

/// A private scratch directory for one test.
fn scratch(name: &str) -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!("j1527-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&directory)
        .unwrap();
    directory
}

/// An end the node acknowledged survives a restart of the infraternal agent, so a
/// permission of that sign-in (or of that one terminal) is refused afterwards
/// (J1668 P1).
#[test]
fn an_acknowledged_end_survives_a_restart() {
    let directory = scratch("durable");
    let (whole, one, session, other) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let before = Denials::open(&directory).unwrap();
    before.end(whole, None).unwrap();
    before.end(one, Some(session)).unwrap();
    drop(before);
    let after = Denials::open(&directory).unwrap();
    assert!(after.ended(whole, None));
    assert!(
        after.ended(whole, Some(other)),
        "a whole sign-in covers every terminal"
    );
    assert!(after.ended(one, Some(session)));
    assert!(
        !after.ended(one, Some(other)),
        "only that terminal of the sign-in"
    );
    assert!(!after.ended(one, None));
    // The file is private.
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(directory.join(Denials::FILE))
            .unwrap()
            .permissions(),
    );
    assert_eq!(mode & 0o777, 0o600);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// An end that cannot be made durable is not acknowledged, and the node still
/// refuses it in memory; at capacity nothing is evicted: the new end is refused.
#[test]
fn an_end_that_cannot_be_stored_is_not_acknowledged_and_nothing_is_evicted() {
    let directory = scratch("full");
    let denials = Denials::open(&directory).unwrap();
    let first = Uuid::new_v4();
    denials.end(first, None).unwrap();
    // The directory vanishes: the end is enforced but not acknowledged.
    std::fs::remove_dir_all(&directory).unwrap();
    let lost = Uuid::new_v4();
    assert!(
        denials.end(lost, None).is_err(),
        "not durable, not acknowledged"
    );
    assert!(denials.ended(lost, None), "but enforced at once");
    // At capacity a new end is refused and the old ones stay.
    let full = Denials::in_memory();
    for _ in 0..Denials::CAPACITY {
        full.end(Uuid::new_v4(), None).unwrap();
    }
    let extra = Uuid::new_v4();
    assert!(full.end(extra, None).is_err());
    assert!(!full.ended(extra, None));
    assert_eq!(full.len(), Denials::CAPACITY, "nothing was evicted");
}
