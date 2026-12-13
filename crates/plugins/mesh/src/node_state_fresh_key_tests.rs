//! The join link's fresh mesh key (#801 L1): `ensure_local_key` is the one writer of a first
//! key, and `Node::bind_fresh_key` is the one exception to retiring unbound mesh state
//! (#265, #325). These tests pin both: the key a join link makes is the key the first start
//! keeps, and the exception binds nothing but exactly that shape and that key.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::node::{Node, ensure_local_key};
use std::os::unix::fs::PermissionsExt as _;

/// The machine fingerprint every test binds to; the real one is never read here.
const MACHINE: Option<[u8; 32]> = Some([7; 32]);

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
    let (bound, public) = fresh_key();
    Node::bind_fresh_key_with_machine(&bound.0, enrolment(), public, MACHINE).unwrap();
    Node::prepare_enrolled_restore_with_machine(&bound.0, enrolment(), MACHINE).unwrap();
    let (store, _) = Store::open(&bound.0).unwrap();
    assert_eq!(store.public_key().unwrap().map(|key| key.0), Some(public));

    let (unbound, _) = fresh_key();
    Node::prepare_enrolled_restore_with_machine(&unbound.0, enrolment(), MACHINE).unwrap();
    let (store, _) = Store::open(&unbound.0).unwrap();
    assert!(
        store.public_key().unwrap().is_none(),
        "unbound state is retired"
    );
}

/// Only the key the roster names is bound: another expected key is refused, and nothing is
/// written.
#[test]
fn a_key_the_roster_does_not_name_is_never_bound() {
    let (directory, public) = fresh_key();
    let mut other = public;
    other[0] ^= 1;
    let error =
        Node::bind_fresh_key_with_machine(&directory.0, enrolment(), other, MACHINE).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!directory.0.join(ENROLMENT_FILE).exists());
}

/// Every other folder shape is refused and left unchanged: more state than a key, a bound
/// folder, a symlinked key, a shared folder, no key, and no machine ID.
#[test]
fn bind_refuses_every_other_shape_and_repairs_nothing() {
    let refused = |directory: &Path, public: [u8; 32], machine: Option<[u8; 32]>| {
        let before = names(directory);
        let error =
            Node::bind_fresh_key_with_machine(directory, enrolment(), public, machine).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(names(directory), before, "a refusal changes nothing");
    };

    let (state, public) = fresh_key();
    write_public(&state.0.join("mesh-public.json"), b"{}").unwrap();
    refused(&state.0, public, MACHINE);

    let (bound, public) = fresh_key();
    Node::bind_fresh_key_with_machine(&bound.0, enrolment(), public, MACHINE).unwrap();
    refused(&bound.0, public, MACHINE);

    let (linked, public) = fresh_key();
    let key = linked.0.join("mesh-private-key");
    let outside = super::tests::Directory::new();
    let moved = outside.0.join("mesh-private-key");
    fs::rename(&key, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &key).unwrap();
    refused(&linked.0, public, MACHINE);

    let (shared, public) = fresh_key();
    fs::set_permissions(&shared.0, fs::Permissions::from_mode(0o750)).unwrap();
    refused(&shared.0, public, MACHINE);

    let empty = super::tests::Directory::new();
    refused(&empty.0, public, MACHINE);

    let (no_machine, public) = fresh_key();
    refused(&no_machine.0, public, None);
}

/// After a failed first start the binding goes, and the same key binds again to the next
/// install's enrolment.
#[test]
fn unbinding_leaves_the_fresh_key_for_the_next_install() {
    let (directory, public) = fresh_key();
    Node::bind_fresh_key_with_machine(&directory.0, enrolment(), public, MACHINE).unwrap();
    Node::unbind_fresh_key(&directory.0).unwrap();
    assert!(!directory.0.join(ENROLMENT_FILE).exists());
    Node::unbind_fresh_key(&directory.0).unwrap();
    let next = crate::enrolment::Enrolment::new(b"coordinator", "host", b"next agent key");
    Node::bind_fresh_key_with_machine(&directory.0, next.clone(), public, MACHINE).unwrap();
    Node::prepare_enrolled_restore_with_machine(&directory.0, next, MACHINE).unwrap();
    let (store, _) = Store::open(&directory.0).unwrap();
    assert_eq!(store.public_key().unwrap().map(|key| key.0), Some(public));
}

/// The folder's entry names, sorted.
fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}
