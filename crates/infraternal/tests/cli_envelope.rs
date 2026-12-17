//! Walks the whole command tree of the real binary: every command answers `--json` with the one envelope, errors included (#239, D299).
//!
//! Commands that change state are probed only with a mistyped option, which fails at the
//! parser before any handler runs. Read-only commands, and component commands pointed at
//! a directory that does not exist, are run for real. Nothing here touches the machine's
//! own infraternal agent, service units or data.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::process::{Command, Output};

use serde_json::Value;

/// Capture the same visible commands in human terminal and pipe modes.
#[cfg(target_os = "linux")]
#[path = "fixtures/terminal_copy.rs"]
mod terminal_copy;

const STATES: [&str; 9] = [
    "ready",
    "running",
    "restarting",
    "stopped",
    "pending",
    "unavailable",
    "refused",
    "failed",
    "unknown",
];

/// Run the shipped CLI with controlled input and capture its output.
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(args)
        .env_remove("NO_COLOR")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the real CLI")
}

/// The real CLI creates an owner-only proof without opening the proxy node state.
#[cfg(all(feature = "plugin-secrets", target_os = "linux"))]
#[test]
fn credential_proxy_user_identity_uses_the_real_command() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = infraternal_test_support::SocketTempDir::new("account-proof").unwrap();
    let proof = fixture.join("account-proof");
    let command = [
        "--json",
        "secrets",
        "identity",
        "init",
        proof.to_str().unwrap(),
    ];
    let created = run(&command);
    assert!(created.status.success());
    // Parse without dumping stdout so a future regression cannot print key bytes.
    let receipt: Value = serde_json::from_slice(&created.stdout).unwrap();
    assert_eq!(
        receipt["data"]["uid"].as_u64(),
        Some(u64::from(nix::unistd::Uid::effective().as_raw()))
    );
    assert_eq!(
        receipt["data"]["renewal_verifier"].as_array().map(Vec::len),
        Some(32)
    );
    let metadata = proof.metadata().unwrap();
    assert_eq!(metadata.len(), 36);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert!(!run(&command).status.success());
}

/// Every non-empty line of standard output must be exactly one envelope.
fn envelopes(label: &str, output: &Output) -> Vec<Value> {
    let text = String::from_utf8(output.stdout.clone()).expect("UTF-8 output");
    assert!(!text.trim().is_empty(), "{label}: empty standard output");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let value: Value =
                serde_json::from_str(line).unwrap_or_else(|_| panic!("{label}: not JSON: {line}"));
            check_envelope(label, &value);
            value
        })
        .collect()
}

fn check_envelope(label: &str, value: &Value) {
    let object = value
        .as_object()
        .unwrap_or_else(|| panic!("{label}: not an object"));
    assert_eq!(object["schema_version"], 1, "{label}");
    assert!(
        object["command"].as_str().is_some_and(|c| !c.is_empty()),
        "{label}: command"
    );
    let ok = object["ok"]
        .as_bool()
        .unwrap_or_else(|| panic!("{label}: ok must be a boolean"));
    assert!(
        STATES.contains(&object["state"].as_str().unwrap_or("")),
        "{label}: state"
    );
    assert!(
        object["message"].as_str().is_some_and(|m| !m.is_empty()),
        "{label}: message"
    );
    let next = object["next"]
        .as_array()
        .unwrap_or_else(|| panic!("{label}: next must be a list"));
    assert!(
        next.len() <= 3 && next.iter().all(Value::is_string),
        "{label}: next"
    );
    assert!(object.contains_key("data"), "{label}: data");
    if ok {
        assert!(
            !object.contains_key("error"),
            "{label}: ok results carry no error"
        );
    } else {
        assert!(
            object["error"]["code"].as_str().is_some(),
            "{label}: error.code"
        );
    }
    for key in object.keys() {
        assert!(
            [
                "schema_version",
                "command",
                "ok",
                "state",
                "message",
                "next",
                "next_step",
                "details",
                "error",
                "data",
            ]
            .contains(&key.as_str()),
            "{label}: unknown field {key}"
        );
    }
}

/// Every visible command path, from the binary's own list.
fn commands() -> Vec<Vec<String>> {
    let output = run(&["skill", "--json"]);
    let envelope = &envelopes("skill --json", &output)[0];
    envelope["data"]["commands"]
        .as_array()
        .expect("command list")
        .iter()
        .map(|entry| {
            entry["command"]
                .as_str()
                .expect("command path")
                .split(' ')
                .map(str::to_owned)
                .collect()
        })
        .collect()
}

/// Every command answers a mistyped option under `--json` with one usage envelope naming it (D303).
#[test]
fn every_command_reports_a_usage_error_in_the_envelope_naming_the_argument() {
    let commands = commands();
    assert!(
        commands.len() >= 5,
        "the tree lists its commands: {commands:?}"
    );
    for path in commands {
        let mut args: Vec<&str> = path.iter().map(String::as_str).collect();
        args.extend(["--json", "--no-such-option"]);
        let label = args.join(" ");
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{label}: usage exits 2");
        assert!(
            output.stderr.is_empty(),
            "{label}: JSON mode writes nothing to stderr"
        );
        let found = envelopes(&label, &output);
        assert_eq!(found.len(), 1, "{label}");
        assert_eq!(found[0]["ok"], false, "{label}");
        assert_eq!(found[0]["error"]["code"], "usage", "{label}");
        assert_eq!(found[0]["error"]["argument"], "--no-such-option", "{label}");
    }
}

/// A bare `infraternal tmux` names the missing tmux command by its placeholder. A list placeholder
/// is rendered `<TMUX-COMMAND>...`; the envelope and the message name it without the dots (#797).
#[cfg(all(feature = "plugin-agent", target_os = "linux"))]
#[test]
fn a_bare_tmux_names_the_missing_tmux_command() {
    for args in [vec!["tmux", "--json"], vec!["--json", "tmux"]] {
        let label = args.join(" ");
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{label}: usage exits 2");
        let found = envelopes(&label, &output);
        assert_eq!(found.len(), 1, "{label}");
        assert_eq!(found[0]["error"]["code"], "usage", "{label}");
        assert_eq!(found[0]["error"]["argument"], "<TMUX-COMMAND>", "{label}");
        let message = found[0]["message"].as_str().unwrap_or_default();
        assert!(
            message.ends_with("needs <TMUX-COMMAND>."),
            "{label}: {message}"
        );
    }
}

#[test]
fn read_only_commands_answer_in_the_envelope() {
    for args in [
        vec!["status", "--json"],
        vec!["--json", "skill"],
        vec!["skill", "status", "--json"],
        vec!["skill", "mesh", "--json"],
        vec!["--json"],
        vec!["server", "--json"],
    ] {
        let label = args.join(" ");
        let output = run(&args);
        let found = envelopes(&label, &output);
        assert_eq!(found.len(), 1, "{label}");
    }
}

#[test]
fn an_unknown_command_is_a_usage_envelope_that_does_not_echo_odd_input() {
    let output = run(&["--json", "https://user:secret@example.test/path"]);
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    assert!(!text.contains("secret"), "{text}");
    envelopes("unknown command", &output);
}

/// Mesh commands report an unavailable agent and offer an explicit state path when useful.
#[cfg(all(feature = "plugin-mesh", feature = "plugin-agent", target_os = "linux"))]
#[test]
fn component_commands_fail_in_the_envelope_when_the_agent_is_not_there() {
    // A directory that does not exist: the call fails before any socket is touched.
    let missing = std::env::temp_dir().join(format!("cli-envelope-missing-{}", std::process::id()));
    assert!(!missing.exists());
    let state = missing.to_str().unwrap();
    for command in [
        ["mesh", "status"],
        ["mesh", "peers"],
        ["mesh", "up"],
        ["mesh", "down"],
    ] {
        let args = [command[0], command[1], "--json", "--state", state];
        let label = args.join(" ");
        let output = run(&args);
        // D303: the infraternal agent is off or unreachable, exit 5.
        assert_eq!(output.status.code(), Some(5), "{label}");
        let found = envelopes(&label, &output);
        assert_eq!(found[0]["error"]["code"], "unreachable", "{label}");
        assert_eq!(found[0]["ok"], false, "{label}");
        assert_eq!(
            found[0]["command"],
            format!("{} {}", command[0], command[1]),
            "{label}"
        );
        assert!(output.stderr.is_empty(), "{label}");
    }
    if !nix::unistd::Uid::effective().is_root() {
        let output = status_in(&missing, &["mesh", "status", "--json"]);
        assert_eq!(output.status.code(), Some(5));
        let found = envelopes("mesh status with no runtime directory", &output);
        let hint = found[0]["next_step"].as_str().expect("runtime advice");
        assert!(hint.contains("--state"), "{hint}");
    }
}

#[test]
fn bare_infraternal_is_the_overview_and_points_to_help() {
    let output = run(&["--json"]);
    // The overview reports the real machine: a configured but stopped service
    // is exit 5, while an unconfigured or healthy machine is exit 0 (#296).
    assert!(matches!(output.status.code(), Some(0 | 5)));
    let found = envelopes("bare", &output);
    assert_eq!(found[0]["ok"], output.status.success());
    if !output.status.success() {
        assert_eq!(found[0]["error"]["code"], "component_down");
    }
    assert!(found[0]["data"]["role"].is_string());
    let next = found[0]["next"].as_array().unwrap();
    assert!(
        next.iter().any(|entry| entry == "infraternal --help"),
        "{next:?}"
    );
    // Text mode is the same answer, on standard output.
    let text = run(&[]);
    assert!(matches!(text.status.code(), Some(0 | 5)));
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("infraternal --help")
    );
}

/// A private machine whose manager always confirms the fixture unit is inactive.
fn status_in(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .env(
            "INFRATERNAL_TEST_SYSTEMD_SYSTEM_UNIT_DIR",
            home.join("system"),
        )
        // The machine's system data folder is a fixture too, so the status probe never reads the host's.
        .env(
            "INFRATERNAL_TEST_LINUX_SYSTEM_BASE",
            home.join("system-base"),
        )
        .env(
            "PATH",
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/inactive-manager"),
        )
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the real CLI")
}

/// Publish and Unpublish must report an absent infraternal agent through the shared envelope.
#[cfg(all(
    feature = "plugin-proxy",
    feature = "plugin-agent",
    target_os = "linux"
))]
#[test]
fn publish_commands_report_the_missing_agent_in_json() {
    use std::os::unix::fs::PermissionsExt;

    // A root invocation could use the real system socket instead of XDG_RUNTIME_DIR.
    if nix::unistd::Uid::effective().is_root() {
        return;
    }
    let home = std::env::temp_dir().join(format!("cli-publish-missing-{}", std::process::id()));
    assert!(!home.exists());
    for command in ["publish", "unpublish"] {
        let output = status_in(&home, &[command, "18741", "--json"]);
        assert_eq!(
            output.status.code(),
            Some(5),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reply = &envelopes(command, &output)[0];
        assert_eq!(reply["command"], command);
        assert_eq!(reply["error"]["code"], "unreachable");
        let hint = reply["next_step"].as_str().expect("runtime advice");
        assert!(hint.contains("login session"), "{hint}");
        assert!(!hint.contains("--state"), "{hint}");
        assert_eq!(output.stderr.len(), 0, "{command}");
    }
    std::fs::create_dir_all(home.join("run")).expect("private runtime fixture");
    std::fs::set_permissions(home.join("run"), std::fs::Permissions::from_mode(0o700))
        .expect("private runtime permissions");
    let results = ["publish", "unpublish"].map(|command| {
        let output = status_in(&home, &[command, "18741", "--json"]);
        (command, output)
    });
    std::fs::remove_dir_all(home).expect("remove private runtime fixture");
    for (command, output) in results {
        assert_eq!(output.status.code(), Some(5), "{command}");
        let reply = &envelopes(command, &output)[0];
        assert_eq!(reply["next_step"], "infraternal status");
    }
}

#[test]
fn status_exits_5_when_something_that_should_run_is_down() {
    let home = std::env::temp_dir().join(format!("cli-status-exit-{}", std::process::id()));
    let units = home.join("config/systemd/user");
    std::fs::create_dir_all(&units).unwrap();
    // An unavailable host manager means Unknown, not confirmed-down. The private
    // manager supplies the inactive observation this exit-code test requires.
    std::fs::write(
        units.join(format!("infraternal-test-{}.service", std::process::id())),
        "[Service]\nExecStart=/usr/bin/infraternal agent run\n",
    )
    .unwrap();
    for args in [vec!["status", "--json"], vec!["--json"]] {
        let output = status_in(&home, &args);
        assert_eq!(output.status.code(), Some(5), "{args:?}");
        let found = envelopes("status down", &output);
        assert_eq!(found[0]["ok"], false);
        assert_eq!(found[0]["error"]["code"], "component_down");
        assert_eq!(output.stderr.len(), 0);
    }
    // Text mode: the report is information, so it is on standard output even though the exit is 5.
    let text = status_in(&home, &["status"]);
    assert_eq!(text.status.code(), Some(5));
    assert!(!text.stdout.is_empty() && text.stderr.is_empty());
    std::fs::remove_dir_all(&home).unwrap();
}

/// `status` on a machine with nothing installed exits 0 and reports role `none`.
///
/// Every probe path (system units, data folder, user units) points into a fixture
/// under the test's own home, so the result does not depend on what the host runs.
#[test]
fn status_exits_0_on_a_machine_with_nothing_installed() {
    let home = std::env::temp_dir().join(format!("cli-status-none-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    // The status probe reads the system unit folder and the system data folder; `status_in`
    // points both at fixtures under `home`, so this runs on any machine, installed or not.
    let output = status_in(&home, &["status", "--json"]);
    assert_eq!(output.status.code(), Some(0));
    let found = envelopes("status none", &output);
    assert_eq!(found[0]["ok"], true);
    assert_eq!(found[0]["data"]["role"], "none");
    std::fs::remove_dir_all(&home).unwrap();
}

#[cfg(feature = "release")]
#[test]
fn a_missing_server_is_not_found_exit_4() {
    let missing = std::env::temp_dir().join(format!("cli-no-server-{}", std::process::id()));
    assert!(!missing.exists());
    let output = run(&[
        "server",
        "release",
        "latest",
        "--json",
        "--data",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(4));
    let found = envelopes("server release latest", &output);
    assert_eq!(found[0]["error"]["code"], "not_found");
}

/// Run the shipped CLI in a throw-away HOME, so a command that still existed could not touch
/// this account's own installation.
fn run_in_empty_home(args: &[&str]) -> Output {
    let home = std::env::temp_dir().join(format!(
        "cli-envelope-removed-{}-{}",
        std::process::id(),
        args.join("_").replace('/', "_")
    ));
    std::fs::create_dir_all(&home).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(args)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env_remove("NO_COLOR")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the real CLI");
    std::fs::remove_dir_all(&home).unwrap();
    output
}

/// The exit status and the envelope's `ok`, `state` and error code: what a caller can tell
/// apart. The echoed argument is left out, because it names the typed word.
fn refusal_shape(label: &str, output: &Output) -> (Option<i32>, Value, Value, Value) {
    let found = envelopes(label, output);
    assert_eq!(found.len(), 1, "{label}");
    (
        output.status.code(),
        found[0]["ok"].clone(),
        found[0]["state"].clone(),
        found[0]["error"]["code"].clone(),
    )
}

/// `hosts add`, `agent move-to-system` and `agent nixos-module` are gone (#1140, #1141; NixOS
/// system mode returns through `up --system` in #1148), and so are the root
/// upgrade's private entry points that were matched before the parser (`__privilege-relay`,
/// `__privilege-channel`, `--promotion-retire`, `--promotion-abandon`). Each is refused
/// exactly as a word that never existed, in the same position.
#[test]
fn hosts_add_and_move_to_system_are_unknown_commands() {
    let host = "00000000000000000000000000000001";
    let uuid = "00000000-0000-4000-8000-000000000001";
    let cases: [(&[&str], &[&str]); 8] = [
        (
            &["hosts", "add", "operator@host.example", "--json"][..],
            &[
                "hosts",
                "no-such-command",
                "operator@host.example",
                "--json",
            ][..],
        ),
        (
            &["agent", "move-to-system", "--json"][..],
            &["agent", "no-such-command", "--json"][..],
        ),
        (
            &["agent", "move-to-system", "--dry-run", "--json"][..],
            &["agent", "no-such-command", "--dry-run", "--json"][..],
        ),
        (
            &["agent", "nixos-module", "--json"][..],
            &["agent", "no-such-command", "--json"][..],
        ),
        (
            &["__privilege-relay", "--json"][..],
            &["__no-such-command", "--json"][..],
        ),
        (
            &["__privilege-channel", "--json"][..],
            &["__no-such-command", "--json"][..],
        ),
        (
            &["--promotion-retire", host, "1000", "--json"][..],
            &["--no-such-option", host, "1000", "--json"][..],
        ),
        (
            &["--promotion-abandon", uuid, uuid, "--json"][..],
            &["--no-such-option", uuid, uuid, "--json"][..],
        ),
    ];
    for (removed, control) in cases {
        let label = removed.join(" ");
        let refused = refusal_shape(&label, &run_in_empty_home(removed));
        let expected = refusal_shape(&control.join(" "), &run_in_empty_home(control));
        assert_eq!(refused, expected, "{label}");
        assert_eq!(refused.0, Some(2), "{label}: usage exits 2");
        assert_eq!(refused.3, "usage", "{label}");
    }
}
