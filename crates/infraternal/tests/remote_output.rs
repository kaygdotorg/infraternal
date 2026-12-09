//! Checks declared remote CLI output against the deployed binary's real operator response [16][202], #163.
#![cfg(feature = "remote")]
#![allow(clippy::expect_used)]

use std::process::{Command, Stdio};

/// `agent run` with a data folder that holds no enrollment refuses in the declared CLI output
/// shape (exit and JSON envelope), without reading any real identity.
#[test]
fn remote_refusal_matches_its_declared_cli_output() {
    // An explicitly absent directory prevents this test from reading any enrolled identity.
    let data = std::env::current_dir()
        .expect("test directory")
        .join(format!("missing-remote-metadata-{}", std::process::id()));
    assert!(!data.exists());
    let output = Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(["--json", "agent", "--data"])
        .arg(&data)
        .arg("run")
        .stdin(Stdio::null())
        .output()
        .expect("run the real CLI");
    assert!(!output.status.success());
    // JSON-mode logging is a separate line; select the operator record by its command.
    let value = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<serde_json::Value>()
        .map(|record| record.expect("JSON response line"))
        .filter(|record| record["command"] == "agent run")
        .last()
        .expect("operator response");
    assert_eq!(value["command"], "agent run");
    assert_eq!(value["state"], "refused");
    assert_eq!(value["ok"], false);
    // No identity: the refusal says the machine has not joined, names the folder it checked
    // and how to join, and exits 4 (not found), before any connection is tried (#802, D311).
    assert_eq!(output.status.code(), Some(4));
    let message = value["message"].as_str().expect("message");
    assert!(message.contains("has not joined a server"), "{message}");
    assert!(message.contains(&data.display().to_string()), "{message}");
    assert_eq!(value["next"][0], "infraternal up <server>");
    assert_eq!(
        serde_json::Deserializer::from_slice(&output.stdout)
            .into_iter::<serde_json::Value>()
            .count(),
        1,
        "no progress line before the refusal"
    );

    let action = infraternal_plugin_remote::cli::agent_actions()
        .into_iter()
        .find(|action| action.command.join(" ") == "agent run")
        .expect("registered remote action");
    let object = value.as_object().expect("operator object");
    for field in &action.output_schema.required {
        assert!(
            object.contains_key(field),
            "actual remote response lacks declared required field {field}"
        );
    }
    if action.output_schema.additional_properties == Some(false) {
        for field in object.keys() {
            assert!(
                action.output_schema.properties.contains_key(field),
                "actual remote response contains undeclared field {field}"
            );
        }
    }
}

#[cfg(not(feature = "plugin-server"))]
#[test]
fn node_build_refuses_server_creation() {
    let output = Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(["server", "--json"])
        .output()
        .expect("run the node server command");
    assert!(!output.status.success());
    let creation = Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(["server", "init", "--json"])
        .output()
        .expect("run the node server-init command");
    assert!(!creation.status.success());
}

/// A scratch folder under the system temporary directory, never inside the checkout, that
/// is removed when the test ends, whether it passes or panics.
struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A stored device key does not turn `status` into the server's status (#802): without
/// `--server` it still reads this machine, offline, so a signed-in Mac sees its own agent.
#[test]
fn status_stays_local_after_sign_in() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let scratch =
        Scratch(std::env::temp_dir().join(format!("status-signed-in-{}", std::process::id())));
    let root = &scratch.0;
    let config = root.join("config/infraternal");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&config)
        .expect("private config folder");
    std::fs::set_permissions(
        root.join("config"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("private config root");
    let credentials = serde_json::json!({
        "version": 1,
        "credentials": [{
            "server": "https://unreachable.invalid",
            "device": "fixture",
            "scopes": ["status:read"],
            "api_key": "fixture-key-not-a-secret",
        }],
    });
    std::io::Write::write_all(
        &mut std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(config.join("credentials.json"))
            .expect("credential file"),
        credentials.to_string().as_bytes(),
    )
    .expect("write credential file");
    let output = Command::new(env!("CARGO_BIN_EXE_infraternal"))
        .args(["status", "--json"])
        .env("XDG_CONFIG_HOME", root.join("config"))
        .stdin(Stdio::null())
        .output()
        .expect("run the real CLI");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("one JSON result");
    assert_eq!(value["command"], "status");
    assert!(
        value["data"]["components"].is_array(),
        "status read this machine: {value}"
    );
    assert_ne!(value["message"], "The server status was read.");
    assert_ne!(value["error"]["code"], "unreachable");
}
