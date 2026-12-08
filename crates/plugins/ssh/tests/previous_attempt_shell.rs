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
/// Two reasons, both from gate hosts, where one account runs every job:
///
/// - Correctness. The checks rightly count a hidden process in the account's
///   `infraternal-agent.service` as the install's own agent: an account has one
///   user manager and one such unit. A gate host's account may run a real
///   agent for another job (an add-host proof), and every case that checks for
///   holders then refused with 73. On build-compute02 that turned 10 cases red
///   while one ran; a stand-in agent of that shape fails 39 cases here, and
///   none in the oracle's own process list.
/// - Time. Each check walks `/proc` and runs a few programs per process of
///   the account: 126 cases took 1,747 s on a gate host against 71 s on a
///   quiet one (350 s with 600 idle processes added; 30 s on their own).
///
/// The fixtures are the oracle's own children, so the cases see exactly what
/// they did before, minus everything else the account runs. Processes exiting
/// mid-scan keep their own deterministic test in
/// `previous_attempt_liveness_review.rs`. Where namespaces are not allowed the
/// oracle shares the host's list and refuses to start beside a live agent of
/// this account, rather than fail with unexplained refusals.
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
        let foreign = foreign_install_processes();
        assert!(
            foreign.is_empty(),
            "this account runs an infraternal agent (pids {foreign:?}); \
             the ownership checks would count it as every fixture's own and refuse. \
             Stop it, or run the oracle where unprivileged namespaces are allowed"
        );
        Command::new("python3")
    }
}

/// Processes of this account that the ownership checks attribute to any
/// install by cgroup alone: those in the agent's unit (`agent_unit_process`
/// in `previous_attempt.sh`). Terminal scopes count only with an endpoint
/// under the checked base, so they cannot reach the fixtures.
fn foreign_install_processes() -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/proc/self")
        .expect("read this process's /proc entry")
        .uid();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            if entry.metadata().ok()?.uid() != uid {
                return None;
            }
            let cgroup = std::fs::read_to_string(entry.path().join("cgroup")).ok()?;
            cgroup
                .lines()
                .any(|line| {
                    line.ends_with("/infraternal-agent.service")
                        || line.contains("/infraternal-agent.service/")
                })
                .then_some(pid)
        })
        .collect()
}

/// Runs the 126 Python cases of `previous_attempt_shell.py` against the
/// shipped scripts and runtime helper: recovery, Start fresh, Replace, Take
/// over and their refusals on real files, processes and sockets.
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
