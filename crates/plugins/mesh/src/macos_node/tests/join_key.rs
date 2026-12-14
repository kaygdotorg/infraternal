//! A join link's key survives the first start (#801 L1, #876): `up` makes the key before the
//! device is enrolled and moves it into the state folder (`macos_key::adopt_join_key`), and the
//! node must keep exactly that key, since the roster record names it. Nothing on the Mac's
//! start path may retire it: the restore rotates only saved state bound to another enrolment.
//!
//! The restore runs in a child test process in user mode. A system-mode restore asks for the
//! key as root ("Mesh key access requires the system service"), and the build hosts run tests
//! without root. User mode reads the same key file through the same restore; only the way the
//! tunnel is opened differs. A first start has no saved state, so it is enabled and opens a
//! tunnel, which in user mode asks the mesh helper, and build hosts run none: the child's
//! first start gets an opener that refuses, which proves the restore got past every check that
//! could retire the key. It then saves the state that start would have saved (disabled, bound
//! to the enrolment) and restores again, as the next start does. Entering user mode is a
//! process-wide switch, so it stays in the child and never leaks into the other tests.

use super::{
    PUBLIC_STATE, SavedState, TestDirectory, enrolment, read_public_state, test_directory,
    write_public_state,
};
use crate::macos_node::Node;
use std::{path::PathBuf, process::Command};

/// The variable that hands the child the state folder to restore.
const CHILD_STATE: &str = "INFRATERNAL_MAC_JOIN_KEY_STATE";
/// The coordinator the enrolment in both processes is made from.
const COORDINATOR: &[u8] = b"coordinator A";

/// The pending join's key folder and the state folder it moves into, side by side.
fn adopted(scratch: &TestDirectory) -> (PathBuf, [u8; 32]) {
    let join = scratch.join("join");
    std::fs::create_dir(&join).expect("join folder");
    std::fs::set_permissions(&join, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .expect("private join folder");
    let public = crate::macos_key::ensure_join_key(&join)
        .expect("join key")
        .0;
    let state = scratch.join("state");
    let moved = std::sync::atomic::AtomicBool::new(false);
    crate::macos_key::adopt_join_key(&join, &state, public, &moved).expect("adopt on this Mac");
    (state, public)
}

/// The first start, and a later one under the same enrolment, keeps the adopted key: no new
/// key, no rotation logged, and the saved state is bound to the enrolment.
#[test]
fn the_first_start_keeps_the_key_a_join_adopted() {
    let scratch = test_directory();
    let (state, public) = adopted(&scratch);

    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--ignored",
            "--exact",
            "macos_node::tests::join_key::a_user_mode_start_of_the_adopted_state",
            "--nocapture",
        ])
        .env(CHILD_STATE, &state)
        .output()
        .expect("run the restore child");
    let words = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && words.contains("1 passed"),
        "the restore child failed: {}\n{words}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(
        crate::macos_key::public_key(&state)
            .expect("read key")
            .map(|key| key.0),
        Some(public),
        "both starts kept the key the roster names"
    );
    assert!(
        !state.join(crate::macos_key::ROTATION_LOG).exists(),
        "nothing rotated the adopted key"
    );
    let persisted = read_public_state(&state.join(PUBLIC_STATE))
        .expect("read state")
        .expect("state saved");
    assert_eq!(persisted.binding, Some(enrolment(COORDINATOR)));
}

/// The child half of [`the_first_start_keeps_the_key_a_join_adopted`]: the first start of the
/// folder the parent prepared, in user mode, up to the tunnel it can't open here, then the next
/// start over the state the first would have saved. It refuses to run without that folder.
#[test]
#[ignore = "launched by the_first_start_keeps_the_key_a_join_adopted"]
fn a_user_mode_start_of_the_adopted_state() {
    let state = PathBuf::from(
        std::env::var_os(CHILD_STATE).expect("the parent supplies the adopted state folder"),
    );
    crate::macos_helper::enter_user_mode();
    let current = enrolment(COORDINATOR);
    let refused = Node::restore_with_open(&state, Some(&current), || {
        Err(std::io::Error::other(NO_TUNNEL))
    })
    .err()
    .expect("a first start with no saved state opens a tunnel");
    assert!(
        refused.to_string().contains(NO_TUNNEL),
        "the first start failed before its tunnel: {refused}"
    );
    write_public_state(
        &state.join(PUBLIC_STATE),
        &SavedState {
            enabled: false,
            binding: Some(current.clone()),
            ..SavedState::default()
        },
    )
    .expect("the state the first start saves");
    Node::restore(&state, Some(&current)).expect("second");
}

/// What the child's first start is told when it asks for its tunnel.
const NO_TUNNEL: &str = "no tunnel in this test";
