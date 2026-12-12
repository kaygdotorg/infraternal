//! Real shim/infraternal-agent ring recovery, approximate repaint and legacy compatibility [13][41].
#![allow(clippy::unwrap_used)]
// Every test here drives a real-binary terminal oracle, which reaches its shell only through the
// test stand-in browser; that needs the debug-only `test-only-fd-browser-peers` build (#893).
#![cfg(feature = "test-only-fd-browser-peers")]
use std::{fs, path::PathBuf, process::Command};

/// Runs the VT reconnect oracle: snapshot limits never close a live reconnect.
#[test]
fn snapshot_limits_never_close_live_reconnect() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The test stand-in browser: the oracle reaches its terminals over the private path (#893).
    let browser = infraternal_test_support::fd_browser_peer::FdBrowserPeer::start().unwrap();
    let output = Command::new("python3")
        .env(
            infraternal_test_support::fd_browser_peer::SOCKET_ENV,
            browser.socket(),
        )
        .current_dir(&root)
        .arg("scripts/verify-vt-reconnect.py")
        .args(["--binary", env!("CARGO_BIN_EXE_infraternal")])
        .output()
        .unwrap();
    let evidence = root.join("target/review-vt2-fixes");
    fs::create_dir_all(&evidence).unwrap();
    fs::write(evidence.join("reconnect.stdout.log"), output.stdout).unwrap();
    fs::write(evidence.join("reconnect.stderr.log"), output.stderr).unwrap();
    // Keep terminal payloads and any subprocess/native failure diagnostics in
    // evidence files. Assertion output contains only this static pointer.
    assert!(
        output.status.success(),
        "reconnect failed; see target/review-vt2-fixes/reconnect.*.log"
    );
}
