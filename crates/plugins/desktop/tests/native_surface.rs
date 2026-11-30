//! Real-pipe coverage for solicited control interleaved with unsolicited native-surface video [D203,D266].
#![cfg(all(feature = "desktop", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use infraternal_plugin_desktop::protocol;
#[allow(dead_code)]
#[path = "../src/native.rs"]
mod native;

/// Video frames stay separate from control replies and force keyframe repair
/// when the queue drops references.
#[test]
fn video_cannot_answer_a_solicited_surface_control_exchange() {
    // A sibling test can fork while a script is open for writing. Execute the
    // tracked fixture directly so no fork can inherit a writer to its inode.
    let fixture = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/surface-control.py"
    ));
    let mut child = native::Native::spawn_surface(fixture).unwrap();
    assert_eq!(
        child.call(protocol::Kind::Start, b"{}").unwrap().0,
        protocol::Kind::Geometry
    );
    let reply = child.call(protocol::Kind::Status, b"{}").unwrap();
    assert_eq!(
        reply,
        (protocol::Kind::State, br#"{"capture_ticks":3}"#.to_vec())
    );
    assert!(
        child.take_surface_gap(),
        "overwritten encoded frames must force decoder repair"
    );
    let video = child.surface_video().unwrap().unwrap();
    assert_eq!(&video[9..], b"newest");
    child.call(protocol::Kind::Status, b"{}").unwrap();
    assert!(
        !child.take_surface_gap(),
        "the newest IDR repairs discarded references"
    );
    assert_eq!(&child.surface_video().unwrap().unwrap()[9..], b"repaired");
}
