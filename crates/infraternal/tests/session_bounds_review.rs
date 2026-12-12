//! Independent real-shim regression for final output and exit after credit starvation [D13,D41,D178], #151.
#![allow(clippy::unwrap_used)]
// Every test here drives a real-binary terminal oracle, which reaches its shell only through the
// test stand-in browser; that needs the debug-only `test-only-fd-browser-peers` build (#893).
#![cfg(feature = "test-only-fd-browser-peers")]

use std::{path::PathBuf, process::Command};

/// Runs the exit-credit oracle: an attached window still gets the final output and the exit
/// after the shim link detaches.
#[test]
fn attached_window_recovers_final_output_and_exit_after_shim_link_detaches() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The test stand-in browser: the oracle reaches its terminals over the private path (#893).
    let browser = infraternal_test_support::fd_browser_peer::FdBrowserPeer::start().unwrap();
    let output = Command::new("python3")
        .env(
            infraternal_test_support::fd_browser_peer::SOCKET_ENV,
            browser.socket(),
        )
        .current_dir(root)
        .env("INFRATERNAL_TEST_RTT", "0")
        .args([
            "scripts/verify-session-exit-credit.py",
            "--binary",
            env!("CARGO_BIN_EXE_infraternal"),
            "--exit-after-detach",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "final output and terminal.exited must reach the still-attached window:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
