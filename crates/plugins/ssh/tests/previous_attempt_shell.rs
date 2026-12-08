//! Keeps the real-file Start fresh and ownership oracles in the ordinary native gate (#189).
#![allow(clippy::expect_used)]

use std::process::{Command, Stdio};

#[allow(dead_code)]
mod common;

/// `unshare` options that give the oracle its own process list: a user
/// namespace that keeps this account's uid (so the scripts still run
/// rootless), a PID namespace, and a mount namespace with a fresh `/proc`.
const OWN_PROCESS_LIST: [&str; 6] = [
    "--user",
    "--map-current-user",
    "--pid",
    "--fork",
    "--mount",
    "--mount-proc",
];

/// The command that runs the oracle, in its own process list when the host
/// allows unprivileged namespaces (#798).
///
/// Every ownership check walks `/proc` and runs a few programs for each process
/// of the account. On a gate host the account also runs every other test, so
/// the oracle's 126 cases took 1,747 s there against 71 s on a quiet host
/// (350 s with 600 idle processes added; 30 s in its own process list). Its
/// fixtures are its own children, so the cases see exactly what they did
/// before, minus other tests' processes. Interference from processes that
/// exit mid-scan keeps its own deterministic test in
/// `previous_attempt_liveness_review.rs`. Where namespaces are not allowed the
/// oracle runs as before.
fn oracle_command() -> Command {
    let isolated = Command::new("unshare")
        .args(OWN_PROCESS_LIST)
        .arg("true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if isolated {
        let mut command = Command::new("unshare");
        command.args(OWN_PROCESS_LIST).arg("python3");
        command
    } else {
        eprintln!("unprivileged namespaces unavailable: the oracle shares the host's process list");
        Command::new("python3")
    }
}

/// Runs the Python ownership oracle (`previous_attempt_shell.py`) against the real setup shell: every
/// recovery and refusal rule of a shared earlier attempt must hold, in a process list of its own.
#[test]
fn shared_ownership_shell_preserves_recovery_and_refusal_invariants() {
    let scratch = common::scratch();
    let output = oracle_command()
        .env("INFRATERNAL_TEST_RUNTIME_HELPER", common::runtime_helper())
        .env("INFRATERNAL_TEST_STATE_ROOT", scratch.as_os_str())
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/previous_attempt_shell.py"
        ))
        .output()
        .expect("run ownership shell oracle");
    assert!(
        output.status.success(),
        "ownership shell oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
