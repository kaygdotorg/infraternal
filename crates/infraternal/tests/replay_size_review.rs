//! Independent #257 checks pair replay geometry with real restart adoption and Snapshot recovery.
#![cfg(feature = "plugin-agent")]
#![allow(clippy::unwrap_used)]
// Every test here drives a real-binary terminal oracle, which reaches its shell only through the
// test stand-in browser; that needs the debug-only `test-only-fd-browser-peers` build (#893).
#![cfg(feature = "test-only-fd-browser-peers")]

use std::{path::PathBuf, process::Command};

/// Runs the replay-size review oracle: adopted raw and snapshot replays keep the geometry from
/// before a resize.
#[test]
fn adopted_raw_and_snapshot_replays_keep_pre_resize_geometry() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The test stand-in browser: the oracle reaches its terminals over the private path (#893).
    let browser = infraternal_test_support::fd_browser_peer::FdBrowserPeer::start().unwrap();
    let output = Command::new("python3")
        .env(
            infraternal_test_support::fd_browser_peer::SOCKET_ENV,
            browser.socket(),
        )
        .current_dir(root)
        .arg("scripts/verify-agent-replay-size-review.py")
        .args(["--binary", env!("CARGO_BIN_EXE_infraternal")])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "adopted replay geometry check failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
