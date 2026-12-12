//! Real-shim retention expiry and typed status after daemon restart [D13,D41,D218], #151.
#![allow(clippy::unwrap_used)]
// Every test here drives a real-binary terminal oracle, which reaches its shell only through the
// test stand-in browser; that needs the debug-only `test-only-fd-browser-peers` build (#893).
#![cfg(feature = "test-only-fd-browser-peers")]

/// Runs the retention oracle: a retained exited session reconnects as ended, with its status.
#[test]
fn bounded_owned_exit_reconnects_as_ended_with_status() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The test stand-in browser: the oracle reaches its terminals over the private path (#893).
    let browser = infraternal_test_support::fd_browser_peer::FdBrowserPeer::start().unwrap();
    let output = std::process::Command::new("python3")
        .env(
            infraternal_test_support::fd_browser_peer::SOCKET_ENV,
            browser.socket(),
        )
        .current_dir(root)
        .env("INFRATERNAL_TEST_RTT", "0")
        .args([
            "scripts/verify-session-retention.py",
            "--binary",
            env!("CARGO_BIN_EXE_infraternal"),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
