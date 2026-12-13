//! A join link's key survives the first start (#801 L1, #876): `up` makes the key before the
//! device is enrolled and moves it into the state folder (`macos_key::adopt_join_key`), and the
//! node must keep exactly that key, since the roster record names it. Nothing on the Mac's
//! start path may retire it: the restore rotates only saved state bound to another enrolment.

use super::{PUBLIC_STATE, TestDirectory, enrolment, read_public_state, test_directory};
use crate::macos_node::Node;

/// The pending join's key folder and the state folder it moves into, side by side.
fn adopted(scratch: &TestDirectory) -> (std::path::PathBuf, [u8; 32]) {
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
    let current = enrolment(b"coordinator A");

    for start in ["first", "second"] {
        Node::restore(&state, Some(&current)).expect(start);
        assert_eq!(
            crate::macos_key::public_key(&state)
                .expect("read key")
                .map(|key| key.0),
            Some(public),
            "the {start} start kept the key the roster names"
        );
    }
    assert!(
        !state.join(crate::macos_key::ROTATION_LOG).exists(),
        "nothing rotated the adopted key"
    );
    let persisted = read_public_state(&state.join(PUBLIC_STATE))
        .expect("read state")
        .expect("state saved");
    assert_eq!(persisted.binding, Some(current));
}
