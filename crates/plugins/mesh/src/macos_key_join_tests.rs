//! A join link's key on a Mac (#801 L1, #876): made in the pending join, moved into the state
//! directory before the first start, and given back after a failed start.
//!
//! These run as the test's own user, so [`ensure_join_key`] takes the user-install path and
//! no keychain is touched. Every folder lives inside one private scratch folder.

#![allow(clippy::expect_used)]

use super::{
    KEY_FILE, LEGACY_PENDING, Legacy, adopt_join_key_on, ensure_join_key, load_or_create_with,
    return_join_key, seams,
};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

/// A private scratch folder removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A new private scratch folder under the system's temporary folder.
fn scratch() -> Scratch {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "infraternal-join-key-{}-{sequence}",
        std::process::id()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .expect("scratch folder");
    Scratch(path)
}

/// The machine ID these tests use for "this Mac"; the real one needs the system tools.
const THIS_MAC: [u8; 32] = [7; 32];

/// [`super::adopt_join_key`] on [`THIS_MAC`].
fn adopt(join: &Path, state: &Path, expected: [u8; 32]) -> std::io::Result<()> {
    adopt_join_key_on(
        join,
        state,
        expected,
        Some(THIS_MAC),
        &AtomicBool::new(false),
    )
}

/// A pending join's key folder in `scratch` holding a fresh key; returns it and the key.
fn join_with_key(scratch: &Scratch) -> (PathBuf, [u8; 32]) {
    let join = scratch.0.join("join-mesh");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&join)
        .expect("join folder");
    let public = ensure_join_key(&join).expect("make the join key");
    (join, public.0)
}

/// The key a first start in `state` loads; the keychain is never asked.
fn started_key(state: &Path) -> [u8; 32] {
    let (_, public) = load_or_create_with(state, || {
        panic!("a first start with an adopted key must not make another")
    })
    .expect("first start");
    public.0
}

/// The fresh join: the key moves into a state folder that did not exist, keeps its owner and
/// mode, the join folder goes, and the first start uses exactly the key the roster names.
#[test]
fn a_join_key_moves_into_new_state_and_the_first_start_keeps_it() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    assert_eq!(
        ensure_join_key(&join).expect("re-run").0,
        public,
        "a re-run offers the same key"
    );
    let state = scratch.0.join("state");

    adopt(&join, &state, public).expect("adopt");

    assert!(!join.exists(), "the empty join folder is removed");
    let metadata = fs::symlink_metadata(state.join(KEY_FILE)).expect("adopted key");
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    assert_eq!(
        fs::symlink_metadata(&state).expect("state").mode() & 0o777,
        0o700
    );
    assert_eq!(started_key(&state), public);
}

/// A user install makes its (empty) state folder before the first start; the key moves in.
#[test]
fn a_join_key_moves_into_an_empty_state_folder() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .expect("empty state");
    fs::write(state.join("unrelated"), b"session").expect("other state file");

    adopt(&join, &state, public).expect("adopt");
    assert_eq!(started_key(&state), public);
}

/// The state folder is bound to this Mac before the key goes in, as a first start binds it,
/// so that start does not refuse the key as copied state.
#[test]
fn the_state_folder_is_bound_to_this_mac_before_the_key_goes_in() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");

    adopt(&join, &state, public).expect("adopt");

    crate::macos_machine::check(&state, Some(THIS_MAC)).expect("bound to this Mac");
    assert!(crate::macos_machine::check(&state, Some([8; 32])).is_err());
}

/// Without this Mac's machine ID, or into a folder another Mac bound, no key moves.
#[test]
fn no_key_moves_without_this_macs_id_or_into_another_macs_folder() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    let moved = AtomicBool::new(false);
    assert!(adopt_join_key_on(&join, &state, public, None, &moved).is_err());
    assert!(!state.join(KEY_FILE).exists());
    assert!(
        !moved.load(Ordering::SeqCst),
        "a refusal before the move marks nothing moved"
    );

    crate::macos_machine::bind(&state, Some([8; 32])).expect("another Mac's record");
    assert!(adopt(&join, &state, public).is_err());
    assert!(!state.join(KEY_FILE).exists());
    assert_eq!(ensure_join_key(&join).expect("join kept").0, public);
}

/// Only the key the accepted roster record names moves: another key is refused and nothing
/// changes, not even a state folder.
#[test]
fn a_key_the_roster_does_not_name_is_refused_unchanged() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    let mut other = public;
    other[0] ^= 1;

    let refused = adopt(&join, &state, other).expect_err("unnamed key");

    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    assert!(!state.exists(), "nothing was made");
    assert_eq!(
        ensure_join_key(&join).expect("still there").0,
        public,
        "the join still holds its key"
    );
}

/// A key is never put beside state that was used: a state folder holding a key or public
/// state is refused, and both folders stay as they were.
#[test]
fn a_used_state_folder_is_refused_unchanged() {
    for used in [KEY_FILE, crate::macos_node::PUBLIC_STATE] {
        let scratch = scratch();
        let (join, public) = join_with_key(&scratch);
        let state = scratch.0.join("state");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .expect("state");
        fs::write(state.join(used), b"left by an earlier enrolment").expect("used file");

        let refused = adopt(&join, &state, public).expect_err(used);

        assert_eq!(refused.kind(), ErrorKind::AlreadyExists, "{used}");
        assert_eq!(
            fs::read(state.join(used)).expect("kept"),
            b"left by an earlier enrolment"
        );
        assert_eq!(ensure_join_key(&join).expect("join kept").0, public);
    }
}

/// The join folder must hold exactly what the key writer left: an extra file, a key reached
/// through a link, or an open folder is refused, never repaired.
#[test]
fn a_join_folder_that_is_not_as_the_writer_left_it_is_refused() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    fs::write(join.join("extra"), b"x").expect("extra file");
    assert_eq!(
        adopt(&join, &state, public).expect_err("extra file").kind(),
        ErrorKind::PermissionDenied
    );
    fs::remove_file(join.join("extra")).expect("remove extra");

    fs::hard_link(join.join(KEY_FILE), scratch.0.join("second-link")).expect("second link");
    assert_eq!(
        adopt(&join, &state, public).expect_err("linked key").kind(),
        ErrorKind::PermissionDenied
    );
    fs::remove_file(scratch.0.join("second-link")).expect("drop link");

    let elsewhere = scratch.0.join("elsewhere");
    fs::rename(join.join(KEY_FILE), &elsewhere).expect("move key away");
    symlink(&elsewhere, join.join(KEY_FILE)).expect("symlinked key");
    assert_eq!(
        adopt(&join, &state, public)
            .expect_err("symlinked key")
            .kind(),
        ErrorKind::PermissionDenied
    );
    fs::remove_file(join.join(KEY_FILE)).expect("drop symlink");
    fs::rename(&elsewhere, join.join(KEY_FILE)).expect("key back");

    fs::set_permissions(&join, fs::Permissions::from_mode(0o750)).expect("open folder");
    assert_eq!(
        adopt(&join, &state, public)
            .expect_err("open folder")
            .kind(),
        ErrorKind::PermissionDenied
    );
    assert!(!state.exists(), "no refusal made the state folder");
}

/// A retry marker the writer left moves with the key, so the first start still retries the
/// slice-1 retirement.
#[test]
fn a_retry_marker_moves_with_the_key() {
    let scratch = scratch();
    let join = scratch.0.join("join-mesh");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&join)
        .expect("join folder");
    let (_, public) = load_or_create_with(&join, || Legacy::Pending).expect("key with marker");
    assert!(join.join(LEGACY_PENDING).exists());
    let state = scratch.0.join("state");

    adopt(&join, &state, public.0).expect("adopt");

    assert!(state.join(LEGACY_PENDING).exists(), "the marker moved");
    assert!(state.join(KEY_FILE).exists());
}

/// After a failed first start the key goes back into the join, the next run offers it again,
/// and the next install adopts it again; anything the failed start wrote stays behind.
#[test]
fn a_returned_key_is_offered_and_adopted_again() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    adopt(&join, &state, public).expect("adopt");
    fs::write(state.join("written-by-the-start"), b"x").expect("start output");

    return_join_key(&state, &join, public).expect("give back");

    assert!(!state.join(KEY_FILE).exists(), "the key left the state");
    assert!(
        state.join("written-by-the-start").exists(),
        "the rest stays"
    );
    assert_eq!(ensure_join_key(&join).expect("re-run").0, public);
    fs::remove_file(state.join("written-by-the-start")).expect("rollback");
    adopt(&join, &state, public).expect("adopt again");
    assert_eq!(started_key(&state), public);
}

/// Giving back removes a state folder it emptied (a system install's rollback removes only an
/// empty base folder), and keeps one that still holds anything.
#[test]
fn giving_back_removes_only_an_emptied_state_folder() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    adopt(&join, &state, public).expect("adopt");

    return_join_key(&state, &join, public).expect("give back");

    assert!(!state.exists(), "the emptied state folder is gone");
    assert_eq!(ensure_join_key(&join).expect("re-run").0, public);
}

/// Giving back with no key to give is an error, never `Ok`: a failed start that removed the
/// adopted key leaves the state folder as it is, and the caller keeps holding the rollback.
#[test]
fn giving_back_a_key_that_is_gone_is_an_error() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    adopt(&join, &state, public).expect("adopt");
    fs::remove_file(state.join(KEY_FILE)).expect("the failed start removed the key");

    let refused = return_join_key(&state, &join, public).expect_err("no key came back");

    assert_eq!(refused.kind(), ErrorKind::NotFound);
    assert!(!join.join(KEY_FILE).exists(), "no key appeared in the join");
    assert!(state.exists(), "the state folder stays for the caller");
}

/// An adoption that fails once the key is linked into the state folder (before the unlink of
/// its join name, a sync, or the removal of the emptied join folder) still reports the key
/// moved (#876): the caller then gives it back before anything removes the state folder, and
/// the next run offers the same key. The first step proves the flag is set before the key's
/// move finishes, not after it.
#[test]
fn an_adoption_that_fails_after_the_key_moved_reports_it_moved() {
    for step in [
        seams::AdoptStep::KeyUnlink,
        seams::AdoptStep::StateSync,
        seams::AdoptStep::JoinSync,
        seams::AdoptStep::RemoveJoin,
        seams::AdoptStep::ParentSync,
    ] {
        let scratch = scratch();
        let (join, public) = join_with_key(&scratch);
        let state = scratch.0.join("state");
        let moved = AtomicBool::new(false);

        seams::fail_adopt_at(Some(step));
        let failed = adopt_join_key_on(&join, &state, public, Some(THIS_MAC), &moved);
        seams::fail_adopt_at(None);

        assert!(failed.is_err(), "{step:?}: the adoption did not fail");
        assert!(
            moved.load(Ordering::SeqCst),
            "{step:?}: the key moved unreported"
        );
        assert!(
            state.join(KEY_FILE).exists(),
            "{step:?}: the key is in the state"
        );
        return_join_key(&state, &join, public).expect("give back");
        assert_eq!(
            ensure_join_key(&join).expect("re-run").0,
            public,
            "{step:?}"
        );
    }
}

/// An adoption that stops between the key's link into the state folder and the unlink of its
/// join name leaves both folders naming one key file (#876). It already counts as moved, and
/// the give-back treats the join's name as the key back: `Ok`, the key in the join, the state
/// name gone. The re-run then offers, and adopts, the same key.
#[test]
fn a_key_named_in_both_folders_is_given_back_once() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    let moved = AtomicBool::new(false);

    seams::fail_adopt_at(Some(seams::AdoptStep::KeyUnlink));
    let failed = adopt_join_key_on(&join, &state, public, Some(THIS_MAC), &moved);
    seams::fail_adopt_at(None);

    failed.expect_err("the adoption stopped before the unlink");
    assert!(
        moved.load(Ordering::SeqCst),
        "the linked key moved unreported"
    );
    let (in_join, in_state) = (
        fs::symlink_metadata(join.join(KEY_FILE)).expect("the join still names the key"),
        fs::symlink_metadata(state.join(KEY_FILE)).expect("the state names the key"),
    );
    assert_eq!(in_join.ino(), in_state.ino(), "one file, two names");

    return_join_key(&state, &join, public).expect("the key is already back");

    assert!(!state.join(KEY_FILE).exists(), "the state name is gone");
    let back = fs::symlink_metadata(join.join(KEY_FILE)).expect("the key is in the join");
    assert_eq!(back.nlink(), 1, "the join's key has one name again");
    assert_eq!(ensure_join_key(&join).expect("re-run").0, public);
    adopt(&join, &state, public).expect("the re-run adopts the same key");
    assert_eq!(started_key(&state), public);
}

/// A failed look into the state folder stops the give-back (#876): it is never read as "no key
/// there", which would leave the real key behind while a key file already in the join passed
/// for it. The adopted key stays in the state folder, and the join's file is not touched.
#[test]
fn a_failed_look_into_the_state_folder_gives_nothing_back() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    adopt(&join, &state, public).expect("adopt");
    let (_, other) = join_with_key(&scratch);
    assert_ne!(other, public);

    seams::fail_state_looks(true);
    let refused = return_join_key(&state, &join, public);
    seams::fail_state_looks(false);

    let refused = refused.expect_err("the look failed");
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied, "{refused}");
    assert_eq!(started_key(&state), public, "the adopted key stayed");
    assert_eq!(ensure_join_key(&join).expect("join key").0, other);
}

/// Giving back is `Ok` only with the roster's key in the join (#876): a private key file of
/// ours already at the key's place, when the state folder has no key to give, is not the key
/// that was adopted, so the give-back refuses it instead of reporting the key back.
#[test]
fn a_key_in_the_join_that_is_not_the_adopted_one_is_refused() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    adopt(&join, &state, public).expect("adopt");
    fs::remove_file(state.join(KEY_FILE)).expect("the failed start removed the key");
    let (_, other) = join_with_key(&scratch);
    assert_ne!(other, public);

    let refused = return_join_key(&state, &join, public).expect_err("not the adopted key");

    assert_eq!(refused.kind(), ErrorKind::InvalidData, "{refused}");
    assert!(state.exists(), "the state folder stays for the caller");
}

/// Giving back never replaces a key: a join that already holds one is refused.
#[test]
fn giving_back_never_replaces_a_join_key() {
    let scratch = scratch();
    let (join, public) = join_with_key(&scratch);
    let state = scratch.0.join("state");
    adopt(&join, &state, public).expect("adopt");
    let (_, other) = join_with_key(&scratch);
    assert_ne!(other, public);

    let refused = return_join_key(&state, &join, public).expect_err("join has a key");

    assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
    assert_eq!(started_key(&state), public, "the adopted key stayed");
}
