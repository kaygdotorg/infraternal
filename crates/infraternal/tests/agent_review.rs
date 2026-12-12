//! Deterministic real-shim regressions for multiplexing, Snapshot credit and restart [13][41][81].
#![allow(clippy::unwrap_used)]
// Every test here drives a real-binary terminal oracle, which reaches its shell only through the
// test stand-in browser; that needs the debug-only `test-only-fd-browser-peers` build (#893).
#![cfg(feature = "test-only-fd-browser-peers")]
use std::{path::PathBuf, process::Command};

/// Runs one real-binary oracle script against the built agent, through the test stand-in
/// browser, and fails with its output when the oracle does.
fn probe(script: &str) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The test stand-in browser: the oracle reaches its terminals over the private path (#893).
    let browser = infraternal_test_support::fd_browser_peer::FdBrowserPeer::start().unwrap();
    let output = Command::new("python3")
        .env(
            infraternal_test_support::fd_browser_peer::SOCKET_ENV,
            browser.socket(),
        )
        .current_dir(root)
        .arg(script)
        .args(["--binary", env!("CARGO_BIN_EXE_infraternal")])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{script}:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

#[test]
fn retained_unwritten_input_survives_interleaved_ack_restart() {
    probe("scripts/verify-agent-resume.py");
}
#[test]
fn stalled_terminal_never_delays_control_or_sibling_dispatch() {
    probe("scripts/verify-agent-isolation.py");
}
#[test]
fn repeated_tiny_credit_pauses_preserve_shell_progress() {
    probe("scripts/verify-agent-snapshot.py");
}

/// A browser that resumes on the same stream id after a mid-flood key repaint gets its replay
/// from its own cursor, not from the old attachment's repaint cursor (#477).
#[test]
fn reattached_stream_replays_from_its_cursor_after_a_key_repaint() {
    probe("scripts/verify-agent-reattach-replay.py");
}

#[test]
fn two_writers_keep_independent_ack_and_exact_input_after_restart() {
    probe("scripts/verify-agent-multi.py");
}

#[test]
fn last_typist_selects_its_own_real_pty_dimensions() {
    probe("scripts/verify-agent-writer-size.py");
}

#[test]
fn initial_attach_requires_explicit_credit_before_replay() {
    probe("scripts/verify-agent-attach-credit.py");
}

#[test]
fn reaped_shim_exit_survives_credit_after_starvation_deadline() {
    probe("scripts/verify-session-exit-credit.py");
}

#[test]
fn local_session_counts_and_memory_refusals_follow_real_lifecycle() {
    probe("scripts/verify-session-bounds.py");
}
