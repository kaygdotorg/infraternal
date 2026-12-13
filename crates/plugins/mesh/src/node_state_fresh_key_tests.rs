//! The join link's fresh mesh key (#801 L1): `ensure_local_key` is the one writer of a first
//! key; `Node::bind_fresh_key` and `Node::reset_to_fresh_key` are the one exception to retiring
//! unbound mesh state (#265, #325); `Node::start_over` retires all of it on request. These
//! tests pin all four: the key a join link makes is the key the first start keeps, the
//! exception binds and resets nothing but exactly that shape and that key, and a link made
//! by a failed start is never kept.
//!
//! They bind to this machine's real fingerprint, because `Store::open` checks a saved
//! enrolment against it; the runners all have a machine ID.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::node::{LINK_MADE, Node, ensure_local_key, needs_start_over};
use std::os::unix::fs::PermissionsExt as _;

/// This machine's fingerprint; every bind here uses it.
fn machine() -> Option<[u8; 32]> {
    let machine = machine_fingerprint();
    assert!(machine.is_some(), "these tests need /etc/machine-id");
    machine
}

/// The enrolment an install would make.
fn enrolment() -> crate::enrolment::Enrolment {
    crate::enrolment::Enrolment::new(b"coordinator", "host", b"agent key")
}

/// A folder holding a fresh key, as the join link leaves it, and that key's public half.
fn fresh_key() -> (super::tests::Directory, [u8; 32]) {
    let directory = super::tests::Directory::new();
    let (store, _) = Store::open(&directory.0).unwrap();
    let (_, public) = ensure_local_key(&store).unwrap();
    (directory, public.0)
}

/// A fresh key bound to [`enrolment`].
fn bound_key() -> (super::tests::Directory, [u8; 32]) {
    let (directory, public) = fresh_key();
    Node::bind_fresh_key_with_machine(&directory.0, enrolment(), public, machine()).unwrap();
    (directory, public)
}

/// The key file's bytes, or `None` without one.
fn key_bytes(directory: &Path) -> Option<Vec<u8>> {
    fs::read(directory.join("mesh-private-key")).ok()
}

/// The folder's entry names and contents, sorted, to prove a refusal changed nothing.
fn snapshot(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries: Vec<(String, Vec<u8>)> = fs::read_dir(directory)
        .map(|entries| {
            entries
                .map(|entry| {
                    let entry = entry.unwrap();
                    let bytes = fs::read(entry.path()).unwrap_or_default();
                    (entry.file_name().to_string_lossy().into_owned(), bytes)
                })
                .collect()
        })
        .unwrap_or_default();
    entries.sort();
    entries
}

/// Expect `PermissionDenied` and an unchanged folder.
fn refused_unchanged(directory: &Path, result: impl FnOnce() -> io::Result<()>) {
    let before = snapshot(directory);
    let error = result().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    assert_eq!(snapshot(directory), before, "a refusal changes nothing");
}

/// Write the public state a started node leaves, then mark the mesh as having made a link.
fn started_with_link(directory: &Path, public: [u8; 32]) {
    let (store, _) = Store::open(directory).unwrap();
    store
        .record_interface(&crate::policy::model::PublicKey(public))
        .unwrap();
}

/// The engine's key source is unchanged by the refactor: a saved key is read back, never
/// replaced; without one, a key is made and saved before it is returned.
#[test]
fn ensure_local_key_reads_a_saved_key_and_saves_a_new_one() {
    let directory = super::tests::Directory::new();
    let (store, _) = Store::open(&directory.0).unwrap();
    assert!(store.read_private_key().unwrap().is_none());
    let (_, made) = ensure_local_key(&store).unwrap();
    assert_eq!(store.public_key().unwrap(), Some(made));
    let saved = store.read_private_key().unwrap().unwrap();
    let (_, again) = ensure_local_key(&store).unwrap();
    assert_eq!(again, made, "a saved key is read, not replaced");
    assert_eq!(store.read_private_key().unwrap().unwrap(), saved);
}

/// The key a join link made survives the agent's first start once it is bound; unbound, the
/// first start retires it (the rule the exception leaves in place).
#[test]
fn a_bound_fresh_key_is_the_key_the_first_start_keeps() {
    let (bound, _) = bound_key();
    let kept = key_bytes(&bound.0);
    Node::prepare_enrolled_restore_with_machine(&bound.0, enrolment(), machine()).unwrap();
    assert_eq!(key_bytes(&bound.0), kept);

    let (unbound, _) = fresh_key();
    Node::prepare_enrolled_restore_with_machine(&unbound.0, enrolment(), machine()).unwrap();
    assert_eq!(key_bytes(&unbound.0), None, "unbound state is retired");
}

/// Only the key the roster names is bound: another expected key is refused, and nothing is
/// written.
#[test]
fn a_key_the_roster_does_not_name_is_never_bound() {
    let (directory, public) = fresh_key();
    let mut other = public;
    other[0] ^= 1;
    refused_unchanged(&directory.0, || {
        Node::bind_fresh_key_with_machine(&directory.0, enrolment(), other, machine())
    });
}

/// Every other folder shape is refused and left unchanged: a bound folder, a started node's
/// run files, a symlinked key, a shared folder, no key, and no machine ID.
#[test]
fn bind_refuses_every_other_shape_and_repairs_nothing() {
    let bind = |directory: &Path, public: [u8; 32], machine: Option<[u8; 32]>| {
        refused_unchanged(directory, || {
            Node::bind_fresh_key_with_machine(directory, enrolment(), public, machine)
        });
    };

    let (bound, public) = bound_key();
    bind(&bound.0, public, machine());

    let (ran, public) = fresh_key();
    started_with_link(&ran.0, public);
    bind(&ran.0, public, machine());

    let (linked, public) = fresh_key();
    let key = linked.0.join("mesh-private-key");
    let outside = super::tests::Directory::new();
    let moved = outside.0.join("mesh-private-key");
    fs::rename(&key, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &key).unwrap();
    bind(&linked.0, public, machine());

    let (shared, public) = fresh_key();
    fs::set_permissions(&shared.0, fs::Permissions::from_mode(0o750)).unwrap();
    bind(&shared.0, public, machine());

    let empty = super::tests::Directory::new();
    bind(&empty.0, public, machine());

    let (no_machine, public) = fresh_key();
    bind(&no_machine.0, public, None);
}

/// A failed first start that wrote only files is reset to its key: the next install binds the
/// same key again, and its first start keeps it. The reset retires through the crate's code,
/// leaving the retired baseline, which bind accepts.
#[test]
fn a_file_only_failed_start_resets_to_the_same_key() {
    let (directory, public) = bound_key();
    let kept = key_bytes(&directory.0);
    {
        let (store, _) = Store::open(&directory.0).unwrap();
        store
            .save(&State {
                enabled: true,
                ..State::default()
            })
            .unwrap();
        store
            .record_routes(&BTreeSet::from(["10.69.0.1".parse().unwrap()]))
            .unwrap();
    }
    Node::reset_to_fresh_key(&directory.0, &enrolment(), public).unwrap();
    assert_eq!(key_bytes(&directory.0), kept);
    assert!(!directory.0.join(ENROLMENT_FILE).exists());
    let next = crate::enrolment::Enrolment::new(b"coordinator", "host", b"next agent key");
    Node::bind_fresh_key_with_machine(&directory.0, next.clone(), public, machine()).unwrap();
    Node::prepare_enrolled_restore_with_machine(&directory.0, next, machine()).unwrap();
    assert_eq!(key_bytes(&directory.0), kept);
}

/// Reset refuses, changing nothing, for a key the roster does not name, another install's
/// binding, and a failed start that made a link (its key cannot be kept).
#[test]
fn reset_refuses_another_key_another_install_and_a_made_link() {
    let (directory, public) = bound_key();
    let mut other = public;
    other[0] ^= 1;
    refused_unchanged(&directory.0, || {
        Node::reset_to_fresh_key(&directory.0, &enrolment(), other)
    });
    let stranger = crate::enrolment::Enrolment::new(b"coordinator", "host", b"other agent");
    refused_unchanged(&directory.0, || {
        Node::reset_to_fresh_key(&directory.0, &stranger, public)
    });

    let (linked, public) = bound_key();
    started_with_link(&linked.0, public);
    let before = snapshot(&linked.0);
    let error = Node::reset_to_fresh_key(&linked.0, &enrolment(), public).unwrap_err();
    assert!(needs_start_over(&error));
    assert_eq!(error.to_string(), LINK_MADE);
    assert_eq!(snapshot(&linked.0), before);
    // Reading the folder for the next offer says the same, and retires nothing.
    let error = Node::check_join_folder(&linked.0).unwrap_err();
    assert!(needs_start_over(&error));
    assert_eq!(snapshot(&linked.0), before);
}

/// A folder the next offer can use as it is passes the check: none, a fresh key, and the
/// retired baseline.
#[test]
fn a_fresh_or_retired_join_folder_needs_no_start_over() {
    let none = super::tests::Directory::new();
    Node::check_join_folder(&none.0.join("mesh")).unwrap();
    let (fresh, _) = fresh_key();
    Node::check_join_folder(&fresh.0).unwrap();
    let (retired, public) = bound_key();
    Node::reset_to_fresh_key(&retired.0, &enrolment(), public).unwrap();
    Node::check_join_folder(&retired.0).unwrap();
}

/// The retired baseline bind accepts is exactly the default with the mesh off and no routes:
/// a baseline with the mesh on, or with routes, is refused.
#[test]
fn bind_refuses_a_baseline_that_is_not_retired() {
    for (enabled, routes) in [(true, false), (false, true)] {
        let (directory, public) = fresh_key();
        let (store, _) = Store::open(&directory.0).unwrap();
        store
            .save(&State {
                enabled,
                ..State::default()
            })
            .unwrap();
        let recorded: BTreeSet<IpAddr> = if routes {
            BTreeSet::from(["10.69.0.1".parse().unwrap()])
        } else {
            BTreeSet::new()
        };
        store.record_routes(&recorded).unwrap();
        drop(store);
        refused_unchanged(&directory.0, || {
            Node::bind_fresh_key_with_machine(&directory.0, enrolment(), public, machine())
        });
    }
}

/// Starting over retires everything, the key included, and drops the binding, so the next
/// offer names a new key.
#[test]
fn start_over_retires_the_key_and_the_binding() {
    let (directory, _) = bound_key();
    {
        let (store, _) = Store::open(&directory.0).unwrap();
        store
            .save(&State {
                enabled: true,
                ..State::default()
            })
            .unwrap();
    }
    Node::start_over(&directory.0).unwrap();
    assert_eq!(key_bytes(&directory.0), None);
    assert!(!directory.0.join(ENROLMENT_FILE).exists());
}

/// After a failed first start the binding alone goes, and the same key binds again to the next
/// install's enrolment.
#[test]
fn unbinding_leaves_the_fresh_key_for_the_next_install() {
    let (directory, public) = bound_key();
    Node::unbind_fresh_key(&directory.0).unwrap();
    assert!(!directory.0.join(ENROLMENT_FILE).exists());
    Node::unbind_fresh_key(&directory.0).unwrap();
    let next = crate::enrolment::Enrolment::new(b"coordinator", "host", b"next agent key");
    Node::bind_fresh_key_with_machine(&directory.0, next, public, machine()).unwrap();
}
