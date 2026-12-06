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

/// A connection that ends in an hour, for a person with no named account.
fn open() -> Stream {
    Stream {
        person: None,
        account: None,
        ends_at: boot_now() + 3600,
    }
}

/// Ending a sign-in wakes its watchers, is remembered and can be repeated; ending
/// one terminal wakes only that terminal's watchers.
#[tokio::test]
async fn an_ended_sign_in_wakes_its_watchers_and_is_remembered() {
    let sign_in = Uuid::new_v4();
    let (kept, ended_session) = (Uuid::new_v4(), Uuid::new_v4());
    let mut whole = admit(sign_in, Some(kept), 1, open()).expect("a live sign-in");
    let mut one = admit(sign_in, Some(ended_session), 1, open()).expect("a live terminal");
    assert!(!ended(sign_in, None, 1));
    // One terminal of the sign-in ends: only its watcher wakes.
    end(sign_in, Some(ended_session), ALL).unwrap();
    tokio::time::timeout(Duration::from_secs(5), one.ended())
        .await
        .expect("the ended terminal's watcher woke");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), whole.ended())
            .await
            .is_err(),
        "the other terminal of the sign-in keeps running"
    );
    assert!(ended(sign_in, Some(ended_session), 1));
    assert!(!ended(sign_in, Some(kept), 1));
    // The whole sign-in ends: the remaining watcher wakes.
    end(sign_in, None, ALL).unwrap();
    tokio::time::timeout(Duration::from_secs(5), whole.ended())
        .await
        .expect("the sign-in's watcher woke");
    assert!(ended(sign_in, Some(kept), 1));
    end(sign_in, None, ALL).unwrap();
    assert!(
        admit(sign_in, Some(kept), 1, open()).is_none(),
        "nothing watches an ended sign-in"
    );
    // Another sign-in is unaffected.
    let other = Uuid::new_v4();
    assert!(!ended(other, None, 1));
    assert!(admit(other, None, 1, open()).is_some());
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
    end(sign_in, None, ALL).unwrap();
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
    before.end(whole, None, ALL).unwrap();
    before.end(one, Some(session), ALL).unwrap();
    drop(before);
    let after = Denials::open(&directory).unwrap();
    assert!(after.ended(whole, None, 1));
    assert!(
        after.ended(whole, Some(other), 1),
        "a whole sign-in covers every terminal"
    );
    assert!(after.ended(one, Some(session), 1));
    assert!(
        !after.ended(one, Some(other), 1),
        "only that terminal of the sign-in"
    );
    assert!(!after.ended(one, None, 1));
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
    denials.end(first, None, ALL).unwrap();
    // The directory vanishes: the end is enforced but not acknowledged.
    std::fs::remove_dir_all(&directory).unwrap();
    let lost = Uuid::new_v4();
    assert!(
        denials.end(lost, None, ALL).is_err(),
        "not durable, not acknowledged"
    );
    assert!(denials.ended(lost, None, 1), "but enforced at once");
    // At capacity a new end is refused and the old ones stay.
    let full = Denials::in_memory();
    for _ in 0..Denials::CAPACITY {
        full.end(Uuid::new_v4(), None, ALL).unwrap();
    }
    let extra = Uuid::new_v4();
    assert!(full.end(extra, None, ALL).is_err());
    assert!(!full.ended(extra, None, 1));
    assert_eq!(full.len(), Denials::CAPACITY, "nothing was evicted");
}

/// With the ledger full, a new end is still enforced on the live connections at
/// once (it is only not acknowledged), and nothing new is admitted until room
/// returns: a sign-out never waits on capacity.
#[tokio::test]
async fn a_full_ledger_still_cuts_live_connections_and_admits_nothing_new() {
    let denials = Denials::in_memory();
    let (sign_in, session) = (Uuid::new_v4(), Uuid::new_v4());
    let mut live = denials
        .admit(sign_in, Some(session), 1, open())
        .expect("admitted before the ledger fills");
    for _ in 0..Denials::CAPACITY {
        denials.end(Uuid::new_v4(), None, ALL).unwrap();
    }
    assert!(
        denials.end(sign_in, None, ALL).is_err(),
        "not stored, so not acknowledged"
    );
    tokio::time::timeout(Duration::from_secs(5), live.ended())
        .await
        .expect("the live connection is cut at once");
    assert!(
        denials
            .admit(Uuid::new_v4(), Some(Uuid::new_v4()), 1, open())
            .is_none(),
        "deny-safe while no new denial can be stored"
    );
}

/// A cut is "through generation N": it closes and refuses N and below, and a
/// higher generation issued after a restore is admitted and never reached by it,
/// whether the cut arrives before or after (J1668 round 4).
#[tokio::test]
async fn a_cut_through_a_generation_leaves_a_higher_generation_alone() {
    let denials = Denials::in_memory();
    let (sign_in, session) = (Uuid::new_v4(), Uuid::new_v4());
    let mut old = denials
        .admit(sign_in, Some(session), 1, open())
        .expect("generation 1");
    denials.end(sign_in, Some(session), 1).unwrap();
    tokio::time::timeout(Duration::from_secs(5), old.ended())
        .await
        .expect("the cut closes generation 1");
    assert!(
        denials.admit(sign_in, Some(session), 1, open()).is_none(),
        "1 is refused"
    );
    // The restored rule issues generation 2 under the same sign-in.
    let mut restored = denials
        .admit(sign_in, Some(session), 2, open())
        .expect("generation 2");
    // A delayed repeat of the old cut changes nothing for it.
    denials.end(sign_in, Some(session), 1).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), restored.ended())
            .await
            .is_err(),
        "the delayed cut does not reach generation 2"
    );
    assert!(!denials.ended(sign_in, Some(session), 2));
    // A cut never weakens: a lower one after a higher one keeps the higher.
    denials.end(sign_in, Some(session), 5).unwrap();
    denials.end(sign_in, Some(session), 3).unwrap();
    assert!(denials.ended(sign_in, Some(session), 5));
    // A whole-sign-in end still covers every generation.
    denials.end(sign_in, None, ALL).unwrap();
    assert!(denials.ended(sign_in, Some(session), 99));
}

/// The denial check and the registration are one step: an end committed at any
/// point either refuses the admission or wakes the watcher it registered.
#[tokio::test]
async fn an_end_never_falls_between_the_check_and_the_registration() {
    for _ in 0..200 {
        let denials = std::sync::Arc::new(Denials::in_memory());
        let (sign_in, session) = (Uuid::new_v4(), Uuid::new_v4());
        let ender = {
            let denials = std::sync::Arc::clone(&denials);
            std::thread::spawn(move || denials.end(sign_in, Some(session), 1).unwrap())
        };
        match denials.admit(sign_in, Some(session), 1, open()) {
            None => {}
            Some(mut watcher) => {
                ender.join().unwrap();
                tokio::time::timeout(Duration::from_secs(5), watcher.ended())
                    .await
                    .expect("an admitted connection is woken by the end");
                continue;
            }
        }
        ender.join().unwrap();
    }
}

/// A list with no file is never acknowledged: the end is enforced in memory but
/// the coordinator keeps it and retries, because a restart would forget it
/// (J1668 round 5, P1).
#[test]
fn an_end_is_not_acknowledged_before_a_file_is_attached() {
    let denials = Denials::unattached();
    let (sign_in, session) = (Uuid::new_v4(), Uuid::new_v4());
    assert!(denials.end(sign_in, Some(session), 3).is_err());
    assert!(denials.ended(sign_in, Some(session), 3), "still enforced");
    let directory = std::env::temp_dir().join(format!("j1527-unattached-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    denials.attach(&directory).unwrap();
    assert!(denials.end(sign_in, Some(session), 3).is_ok());
    assert!(directory.join(Denials::FILE).exists());
    let _ = std::fs::remove_dir_all(&directory);
}

/// A cut that reaches further is dated from now, not from the first cut, so it
/// is retained for the full window; a repeat or a lower cut keeps its date.
#[test]
fn a_newer_cut_is_retained_from_its_own_time() {
    let directory = std::env::temp_dir().join(format!("j1527-retain-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let (sign_in, session) = (Uuid::new_v4(), Uuid::new_v4());
    let old = unix_now() - ENDED_FOR.as_secs() + 100;
    let stored = vec![Stored {
        sign_in,
        session,
        through: 1,
        learned: old,
    }];
    std::fs::write(
        directory.join(Denials::FILE),
        serde_json::to_vec(&stored).unwrap(),
    )
    .unwrap();
    let denials = Denials::open(&directory).unwrap();
    let learned = || -> u64 {
        let kept: Vec<Stored> =
            serde_json::from_slice(&std::fs::read(directory.join(Denials::FILE)).unwrap()).unwrap();
        kept[0].learned
    };
    denials.end(sign_in, Some(session), 1).unwrap();
    assert_eq!(learned(), old, "a repeat does not renew");
    denials.end(sign_in, Some(session), 5).unwrap();
    assert!(learned() >= unix_now() - 5, "a higher cut renews");
    assert!(denials.ended(sign_in, Some(session), 5));
    let _ = std::fs::remove_dir_all(&directory);
}

/// The end is the least of seven days from admission, the signed bound and the
/// certificate's end, measured once from the clocks at admission.
#[test]
fn the_end_is_the_least_of_the_three_bounds() {
    let (wall, boot) = (1_000_000, 500);
    let day = 86_400;
    assert_eq!(
        ends_at(wall, boot, wall + 30 * day, wall + 30 * day),
        boot + 7 * day
    );
    assert_eq!(
        ends_at(wall, boot, wall + 3 * day, wall + 30 * day),
        boot + 3 * day
    );
    assert_eq!(
        ends_at(wall, boot, wall + 30 * day, wall + 2 * day),
        boot + 2 * day
    );
    // Already over at admission: ends at once.
    assert_eq!(ends_at(wall, boot, wall - 1, wall + day), boot);
}

/// A signed renewal moves the end of the open connection it names, and only that
/// one: the person, account and generation must match, and a cut refuses it.
#[tokio::test]
async fn a_renewal_extends_only_the_connection_it_names_and_never_after_a_cut() {
    let (sign_in, session, person) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let stream = |generation_person| Stream {
        person: Some(generation_person),
        account: Some("a".into()),
        ends_at: boot_now() + 1,
    };
    let mut named = admit(sign_in, Some(session), 2, stream(person)).unwrap();
    let mut other_person = admit(sign_in, Some(session), 2, stream(Uuid::new_v4())).unwrap();
    let wall = unix_now();
    // An older generation than the connection's, a wrong account: nothing moves.
    assert!(!renew(sign_in, session, 1, person, Some("a"), wall + 3600));
    assert!(!renew(sign_in, session, 2, person, Some("b"), wall + 3600));
    assert!(renew(sign_in, session, 2, person, Some("a"), wall + 3600));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), other_person.ended()).await,
        Ok(Ended::Bound),
        "the other person's connection still ends at its own bound"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(500), named.ended())
            .await
            .is_err(),
        "the renewed connection outlives its first bound"
    );
    // A renewal never goes past seven days from itself.
    assert!(renew(
        sign_in,
        session,
        2,
        person,
        Some("a"),
        wall + 30 * 86_400
    ));
    // After a cut through its generation, a renewal is refused.
    end(sign_in, Some(session), 2).unwrap();
    assert_eq!(named.ended().await, Ended::Cut);
    assert!(!renew(sign_in, session, 2, person, Some("a"), wall + 3600));
}
