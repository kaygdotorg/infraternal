//! Real-daemon D81 idle canaries and unsolicited exit censuses after create/adopt [D13,D81], #168.
#![allow(clippy::unwrap_used, clippy::expect_used)]
// Every test here drives a real-binary terminal oracle, which reaches its shell only through the
// test stand-in browser; that needs the debug-only `test-only-fd-browser-peers` build (#893).
#![cfg(feature = "test-only-fd-browser-peers")]
use std::{path::PathBuf, process::Command};

/// Runs the exit-events oracle: an idle agent notices unattached and adopted shims exiting
/// without being asked.
#[test]
fn idle_daemon_discovers_unattached_and_adopted_shim_exit_without_requests() {
    // The test stand-in browser: the oracle reaches its terminals over the private path (#893).
    let browser = infraternal_test_support::fd_browser_peer::FdBrowserPeer::start().unwrap();
    let output = Command::new("python3")
        .env(
            infraternal_test_support::fd_browser_peer::SOCKET_ENV,
            browser.socket(),
        )
        .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .arg("scripts/verify-session-exit-events.py")
        .args([
            "--binary",
            env!("CARGO_BIN_EXE_infraternal"),
            "--samples",
            "8",
        ])
        .env("INFRATERNAL_TEST_RTT", "0")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "idle/exit oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
}
