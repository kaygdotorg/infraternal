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

/// Ending a sign-in wakes its watchers once, is remembered and can be repeated.
#[test]
fn an_ended_sign_in_wakes_its_watchers_and_is_remembered() {
    let sign_in = Uuid::new_v4();
    let mut watcher = watch(sign_in).expect("a live sign-in");
    assert!(!*watcher.borrow_and_update());
    assert!(!ended(sign_in));
    end(sign_in);
    // The signal is dropped with the entry, but the watcher still reads the last value.
    assert!(*watcher.borrow());
    assert!(ended(sign_in));
    end(sign_in);
    assert!(watch(sign_in).is_none(), "nothing watches an ended sign-in");
    // Another sign-in is unaffected.
    let other = Uuid::new_v4();
    assert!(!ended(other));
    assert!(watch(other).is_some());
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
    end(sign_in);
    assert!(!resumable.may_resume(&admitted), "signed out");
    // A permission that names no sign-in resumes until the list forgets it.
    let free = permission(None);
    resumable.admitted(&free);
    assert!(resumable.may_resume(&free));
}
