//! Exercises D314 command discovery, structured errors and same-host authority (#251).
#![cfg(all(feature = "plugin-agent", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(args)
        .output()
        .expect("run CLI")
}

#[test]
fn sessions_commands_are_registered_and_have_generated_skills() {
    for args in [
        vec!["sessions", "--help"],
        vec!["sessions", "new", "--help"],
        vec!["sessions", "send", "--help"],
        vec!["sessions", "read", "--help"],
        vec!["sessions", "close", "--help"],
        vec!["skill", "sessions", "send"],
    ] {
        let out = run(&args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_ne!(out.stdout, [] as [u8; 0]);
    }
}

#[test]
fn sessions_read_requires_last_before_connecting() {
    let out = run(&[
        "--json",
        "sessions",
        "--state",
        "/tmp/infraternal-review-missing-state",
        "read",
        "local:build",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "missing --last must be usage, got {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON envelope");
    assert_eq!(envelope["error"]["code"], "usage");
    assert_eq!(envelope["error"]["argument"], "--last");
}

#[test]
fn generated_sessions_skill_does_not_expose_the_private_list_cursor() {
    let out = run(&["skill", "sessions"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let skill = String::from_utf8_lossy(&out.stdout);
    assert!(
        !skill.contains("`after` (option"),
        "generated sessions skill advertises the CLI-private pagination cursor:\n{skill}"
    );
}

/// Malformed session targets, counts and names are usage errors (exit 2) with a JSON envelope
/// that says what to do next.
#[test]
fn sessions_invalid_targets_have_usage_envelope_and_fix() {
    for args in [
        vec!["sessions", "send", "missing-separator", "hello", "--json"],
        vec!["sessions", "read", "local:build", "--last", "0", "--json"],
        vec!["sessions", "new", "local", "--name", "../bad", "--json"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2));
        let envelope: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("JSON envelope");
        assert_eq!(envelope["schema_version"], 1);
        assert_eq!(envelope["ok"], false);
        assert!(
            !envelope["next"].as_array().unwrap().is_empty(),
            "{envelope}"
        );
    }
}

/// A missing infraternal agent is named as not running, with what to check, instead of a
/// vague "could not accept this request" (#794).
#[test]
fn sessions_without_a_running_infraternal_agent_say_so() {
    let out = run(&[
        "--json",
        "sessions",
        "--state",
        "/tmp/infraternal-j794-missing-state",
        "local",
    ]);
    assert_eq!(
        out.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON envelope");
    assert_eq!(
        envelope["message"],
        "The infraternal agent on this host is not running."
    );
    assert!(
        envelope["details"]
            .as_str()
            .is_some_and(|d| d.contains("socket")),
        "{envelope}"
    );
    assert_eq!(envelope["next"][0], "infraternal status");
}

#[test]
fn sessions_never_accept_attach() {
    let out = run(&["sessions", "attach", "local:build", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["ok"], false);
}

#[test]
fn literal_program_pipe_rejects_invalid_input_before_startup() {
    use std::io::Write;
    use std::process::Stdio;
    for bytes in [
        Vec::new(),
        b"unterminated".to_vec(),
        b"\0arg\0".to_vec(),
        vec![b'x'; 8193],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_infraternal"))
            .args([
                "__shim",
                "--session",
                "0123456789abcdef0123456789abcdef",
                "--uid",
                "0",
                "--command-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(&bytes);
        assert!(!child.wait().unwrap().success());
    }
}

/// Runs the CLI sessions oracle: saved-shell automation keeps its sockets in a directory only
/// the owner can enter.
#[cfg(feature = "test-only-fd-browser-peers")] // Reaches its shell through the test stand-in browser (#893).
#[test]
fn saved_shell_automation_uses_an_owner_only_socket_directory() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The test stand-in browser: the oracle reaches its terminals over the private path (#893).
    let browser = infraternal_test_support::fd_browser_peer::FdBrowserPeer::start().unwrap();
    let output = Command::new("python3")
        .env(
            infraternal_test_support::fd_browser_peer::SOCKET_ENV,
            browser.socket(),
        )
        .current_dir(root)
        .args([
            "scripts/test-cli-sessions.py",
            env!("CARGO_BIN_EXE_infraternal"),
        ])
        .env("INFRATERNAL_TEST_RTT", "0")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The #797 verbs are registered, have skills, and refuse bad input before connecting.
#[test]
fn wait_watch_rename_windows_and_tmux_are_registered_with_skills() {
    for args in [
        vec!["sessions", "wait", "--help"],
        vec!["sessions", "watch", "--help"],
        vec!["sessions", "rename", "--help"],
        vec!["windows", "--help"],
        vec!["windows", "open", "--help"],
        vec!["windows", "focus", "--help"],
        vec!["windows", "close", "--help"],
        vec!["tmux", "--help"],
        vec!["skill", "sessions", "wait"],
        vec!["skill", "windows", "open"],
        vec!["skill", "tmux"],
    ] {
        let out = run(&args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_ne!(out.stdout, [] as [u8; 0], "{args:?}");
    }
    let help = String::from_utf8_lossy(&run(&["--help"]).stdout).into_owned();
    assert!(
        !help.contains("canvas"),
        "there is no canvas command or alias (D493):\n{help}"
    );
}

/// Every usage refusal is a version-1 envelope with exit 2 and a next step, before any socket.
#[test]
fn new_verbs_refuse_bad_input_with_the_fix() {
    let state = ["--state", "/tmp/infraternal-review-missing-state"];
    for tail in [
        vec!["sessions", "wait", "local:build"],
        vec!["sessions", "wait", "local:build", "--until-idle", "soon"],
        vec!["sessions", "wait", "local:build", "--match", "("],
        vec![
            "sessions",
            "wait",
            "local:build",
            "--until-idle",
            "2s",
            "--timeout",
            "25h",
        ],
        vec!["sessions", "rename", "local:build", "../bad"],
        vec!["windows", "open", "local:build", "--note", "a\u{7}b"],
        vec!["tmux", "attach", "-t", "build"],
        vec!["tmux", "kill-server"],
        vec!["tmux", "new-session", "-c", "/tmp"],
    ] {
        // `--state` belongs to the sessions and windows groups; tmux takes its words as they are.
        let mut args = vec!["--json", tail[0]];
        if tail[0] != "tmux" {
            args.extend(state);
        }
        args.extend(&tail[1..]);
        let out = run(&args);
        let envelope: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("{args:?}: {}", String::from_utf8_lossy(&out.stderr)));
        assert_eq!(envelope["ok"], false, "{args:?}: {envelope}");
        assert_eq!(out.status.code(), Some(2), "{args:?}: {envelope}");
        assert!(
            !envelope["next"].as_array().unwrap().is_empty(),
            "{args:?}: {envelope}"
        );
    }
}

/// `--beside` and `--below` exclude each other, and either works without a value.
#[test]
fn windows_open_takes_one_side() {
    let out = run(&[
        "windows",
        "open",
        "local:build",
        "--beside",
        "--below",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
