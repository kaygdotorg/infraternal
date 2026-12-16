//! Local manager-property regressions for both service roles and scopes (#237, D299, D303).
#![allow(clippy::unwrap_used)]
use nix::sys::time::TimeValLike;
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

/// Every manager state of both roles in both scopes reads the same in text and JSON: its
/// label, exit code, last exit or signal while restarting, and the right `journalctl` scope.
#[test]
fn service_states_are_truthful_in_text_and_json() {
    let root = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(
            || {
                std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
                    .join(".cache/codex-scratch/status-crash-loop-237/target")
            },
            std::path::PathBuf::from,
        )
        .join(format!("status-restart-fixture-{}", std::process::id()));
    let now = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .unwrap()
        .num_microseconds();
    // Fixture managers run with a PATH holding only themselves; they stamp fresh
    // starts with the interpreter the other real-binary fixtures already use.
    let python = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v python3"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert!(!python.is_empty(), "the status fixtures need python3");
    let cases = [
        (
            "activating",
            "auto-restart",
            45,
            now,
            1,
            1,
            "Restarting repeatedly",
            "restarting",
            5,
        ),
        (
            "active",
            "auto-restart",
            45,
            now,
            1,
            1,
            "Restarting repeatedly",
            "restarting",
            5,
        ),
        (
            "active",
            "running",
            46,
            now,
            2,
            11,
            "Restarting repeatedly",
            "restarting",
            5,
        ),
        (
            "delayed",
            "auto-restart",
            45,
            now,
            1,
            1,
            "Restarting repeatedly",
            "restarting",
            5,
        ),
        (
            "busy",
            "auto-restart",
            45,
            now,
            1,
            1,
            "Restarting repeatedly",
            "restarting",
            5,
        ),
        (
            "busy-active",
            "running",
            0,
            now,
            0,
            0,
            "Running",
            "running",
            0,
        ),
        ("active", "running", 0, 1, 0, 0, "Running", "running", 0),
        ("active", "running", 46, 1, 0, 0, "Running", "running", 0),
        ("inactive", "dead", 0, 1, 0, 0, "Stopped", "stopped", 5),
        ("failed", "failed", 45, now, 1, 1, "Failed", "failed", 5),
        ("unknown", "", 0, 0, 0, 0, "Unknown", "unknown", 0),
    ];
    for scope in ["system", "user"] {
        for role in ["server", "agent"] {
            let home = root.join(format!("{scope}-{role}"));
            let system = home.join("system");
            let config = home.join("config");
            let units = if scope == "system" {
                system.clone()
            } else {
                config.join("systemd/user")
            };
            fs::create_dir_all(&units).unwrap();
            fs::create_dir_all(home.join("bin")).unwrap();
            // The unit's program is one this fixture makes, so whether it exists never
            // depends on the computer running the test: a missing server program adds its
            // own note to the row (#1123), which the test below checks.
            let program = present_program(&home);
            fs::write(
                units.join(format!("infraternal-{role}.service")),
                format!("[Service]\nExecStart={} {role}\n", program.display()),
            )
            .unwrap();
            let manager = home.join("bin/systemctl");
            for (active, sub, restarts, started, code, status, label, state, exit) in cases {
                // A recent start is stamped when the manager is asked, one
                // second before that moment: a single cold status run on a
                // loaded host can take longer than the 10 s restart window, so
                // a value frozen when this fixture is written can age out (#334).
                let started = if started == now {
                    format!(
                        "$({python} -c 'import time; print(int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e6) - 1000000)')"
                    )
                } else {
                    started.to_string()
                };
                let scope_check = if scope == "user" {
                    "test \"$1\" = --user || exit 1\nshift\n"
                } else {
                    "test \"$1\" = show || exit 1\n"
                };
                // Delayed responses still exercise the child-exit wakeup and
                // the two observations of a fresh active service. The matrix
                // runs under a hang-sized budget: it checks how states read,
                // and a cold debug binary can spend seconds of a 500 ms window
                // on its own page faults (#334); with its pages evicted under
                // two agent suites one run exceeded 30 s. No case here waits
                // for the budget to expire, so its size costs passing runs
                // nothing. The budget's structure (one deadline for both
                // observations) is a unit test in infraternal-status.
                let delay = match active {
                    "delayed" => "/bin/sleep 0.025\n",
                    "busy" => "/bin/sleep 0.3\n",
                    "busy-active" => "/bin/sleep 0.075\n",
                    _ => "",
                };
                let active = match active {
                    "delayed" | "busy" => "activating",
                    "busy-active" => "active",
                    _ => active,
                };
                let response = if active == "unknown" {
                    "exit 1".to_owned()
                } else {
                    format!(
                        "printf '%s\\n' ActiveState={active} SubState={sub} MainPID=42 Result=exit-code NRestarts={restarts} ExecMainStartTimestampMonotonic={started} ExecMainCode={code} ExecMainStatus={status}"
                    )
                };
                fs::write(
                    &manager,
                    format!("#!/bin/sh\n{scope_check}{delay}{response}\n"),
                )
                .unwrap();
                fs::set_permissions(&manager, fs::Permissions::from_mode(0o755)).unwrap();
                for json in [false, true] {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_infraternal"));
                    cmd.arg("status");
                    if json {
                        cmd.arg("--json");
                    }
                    let output = cmd
                        .env_clear()
                        .env("HOME", &home)
                        .env("XDG_CONFIG_HOME", &config)
                        .env("INFRATERNAL_TEST_SYSTEMD_SYSTEM_UNIT_DIR", &system)
                        .env("PATH", home.join("bin"))
                        .env("INFRATERNAL_TEST_MANAGER_QUERY_BUDGET_MS", "120000")
                        .output()
                        .unwrap();
                    let text = String::from_utf8(output.stdout).unwrap();
                    assert!(text.contains(label), "{scope}/{role}/{active}: {text}");
                    assert_eq!(output.status.code(), Some(exit), "{text}");
                    if state == "restarting" {
                        assert!(
                            text.contains(if code == 1 {
                                "last exit status 1"
                            } else {
                                "last signal 11"
                            }),
                            "{text}"
                        );
                        assert!(text.contains("journalctl"), "{text}");
                        assert_eq!(
                            text.contains("journalctl --user"),
                            scope == "user",
                            "{text}"
                        );
                    }
                    if json {
                        let envelope: serde_json::Value = serde_json::from_str(&text).unwrap();
                        assert_eq!(envelope["schema_version"], 1);
                        assert_eq!(envelope["state"], state);
                        assert_eq!(envelope["ok"], exit == 0);
                        assert_eq!(
                            envelope["data"]["role"],
                            if role == "server" { "server" } else { "host" }
                        );
                        assert_eq!(envelope["error"].is_object(), exit != 0);
                    }
                }
            }
        }
    }
    fs::remove_dir_all(root).unwrap();
}

/// Makes `<home>/program/infraternal` and returns its path: a unit naming it names a program
/// that exists. `status` only asks whether the file is there; it never runs it.
fn present_program(home: &std::path::Path) -> std::path::PathBuf {
    let folder = home.join("program");
    fs::create_dir_all(&folder).unwrap();
    let program = folder.join("infraternal");
    fs::write(&program, "").unwrap();
    program
}

/// A failed system server unit whose program is gone says so in its row, next to its last
/// exit, and `status` names the fix (#1123). The row is read from the JSON, where the detail
/// is one string: the text table wraps a long detail at the column width.
#[test]
fn a_server_unit_whose_program_is_gone_says_so() {
    let home = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(
            || {
                std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
                    .join(".cache/codex-scratch/status-crash-loop-237/target")
            },
            std::path::PathBuf::from,
        )
        .join(format!("status-missing-program-{}", std::process::id()));
    let system = home.join("system");
    let config = home.join("config");
    fs::create_dir_all(&system).unwrap();
    fs::create_dir_all(home.join("bin")).unwrap();
    let gone = home.join("program/gone");
    fs::write(
        system.join("infraternal-server.service"),
        format!("[Service]\nExecStart={} server\n", gone.display()),
    )
    .unwrap();
    let manager = home.join("bin/systemctl");
    fs::write(
        &manager,
        "#!/bin/sh\ntest \"$1\" = show || exit 1\nprintf '%s\\n' ActiveState=failed SubState=failed MainPID=0 Result=exit-code NRestarts=0 ExecMainStartTimestampMonotonic=1 ExecMainCode=1 ExecMainStatus=1\n",
    )
    .unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(["status", "--json"])
        .env_clear()
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config)
        .env("INFRATERNAL_TEST_SYSTEMD_SYSTEM_UNIT_DIR", &system)
        .env("PATH", home.join("bin"))
        .env("INFRATERNAL_TEST_MANAGER_QUERY_BUDGET_MS", "120000")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let envelope: serde_json::Value = serde_json::from_str(&text).unwrap();
    let note = format!("its program {} is missing", gone.display());
    let details: Vec<&str> = envelope["data"]["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|component| component["state_detail"].as_str())
        .filter(|detail| detail.contains(&note))
        .collect();
    assert_eq!(details.len(), 1, "{text}");
    assert_eq!(envelope["state"], "failed", "{text}");
    assert!(
        text.contains(&format!(
            "The server service starts {}, which is missing.",
            gone.display()
        )),
        "{text}"
    );
    fs::remove_dir_all(home).unwrap();
}
