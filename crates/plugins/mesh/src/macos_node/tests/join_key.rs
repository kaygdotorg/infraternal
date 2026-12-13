//! A join link's key survives the first start (#801 L1, #876): `up` makes the key before the
//! device is enrolled and moves it into the state folder (`macos_key::adopt_join_key`), and the
//! node must keep exactly that key, since the roster record names it. Nothing on the Mac's
//! start path may retire it: the restore rotates only saved state bound to another enrolment.
//!
//! The restore runs in a child test process in user mode. A system-mode restore asks for the
//! key as root ("Mesh key access requires the system service"), and the build hosts run tests
//! without root. User mode reads the same key file through the same restore; only the way the
//! tunnel is opened differs, and a restore opens no tunnel. Entering user mode is a
//! process-wide switch, so it stays in the child and never leaks into the other tests.

use super::{PUBLIC_STATE, TestDirectory, enrolment, read_public_state, test_directory};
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
    crate::macos_key::adopt_join_key(&join, &state, public).expect("adopt on this Mac");
    (state, public)
}

/// The first start, and every later one under the same enrolment, keeps the adopted key: no
/// new key, no rotation logged, and the saved state is bound to the enrolment.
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

/// The child half of [`the_first_start_keeps_the_key_a_join_adopted`]: two enrolled restores of
/// the folder the parent prepared, in user mode. It refuses to run without that folder.
#[test]
#[ignore = "launched by the_first_start_keeps_the_key_a_join_adopted"]
fn a_user_mode_start_of_the_adopted_state() {
    let state = PathBuf::from(
        std::env::var_os(CHILD_STATE).expect("the parent supplies the adopted state folder"),
    );
    crate::macos_helper::enter_user_mode();
    let current = enrolment(COORDINATOR);
    for start in ["first", "second"] {
        Node::restore(&state, Some(&current)).expect(start);
    }
}
