//! Local credential proxy key setup and audit commands (D415).
//!
//! Keys are read only from standard input. Command arguments carry names and
//! policy file paths, so shell history and process listings never see key bytes.

use crate::cli::output::{CommandResult, CommandState, Exit, emit};
use clap::ArgMatches;
use infraternal_plugin_secrets::{
    proxy_node::{add_local_key, local_uses, set_local_mode},
    proxy_vault::{HostMode, KeyPolicy},
};
use serde_json::json;
use std::{
    fs::File,
    io::{self, IsTerminal as _, Read as _},
    path::Path,
    process::ExitCode,
};
use zeroize::Zeroizing;

/// Keep setup files small enough to parse before opening the private vault.
const MAX_POLICY: u64 = 64 * 1024;
/// Highest credential size accepted by the local vault, plus its line ending.
const MAX_INPUT: u64 = 4098;

/// The refusal when no root-run infraternal agent holds the proxy vault here.
///
/// It says what is needed and why, rather than "no trusted system node" (#794): the vault
/// lives with a root-run infraternal agent, and a user install cannot hold it.
fn no_system_agent(command: &str) -> CommandResult<serde_json::Value> {
    CommandResult::new(
        command,
        CommandState::Refused,
        "The credential proxy needs the infraternal agent installed as a system (root) service.",
        json!({}),
    )
    .with_details(
        "Its keys live with a root-run infraternal agent. This machine has none, or its unit is not root-owned; a user install cannot hold them.",
    )
    .with_next_step("Run this on the machine marked as the credential proxy, as root.")
}

/// Send account commands to the caller adapter and keep vault commands on the system node.
pub fn run(command: &str, matches: &ArgMatches, json_output: bool) -> ExitCode {
    // Account commands run on the caller's node and must work without a local proxy vault.
    if matches!(command, "secrets identity init" | "secrets use") {
        return super::proxy_program::run(command, matches, json_output);
    }
    let state =
        infraternal_status::trusted_system_agent_state(&infraternal_status::Roots::detect());
    let Ok(Some(state)) = state else {
        return emit(no_system_agent(command), json_output, Exit::NotAllowed);
    };
    let result = match command {
        "secrets key add" => key_add(&state, matches).map(|()| ("Key saved.", json!({}))),
        "secrets key mode" => {
            key_mode(&state, matches).map(|()| ("Key host policy saved.", json!({})))
        }
        "secrets log" => {
            local_uses(&state).map(|rows| ("Recent credential proxy uses.", json!({"uses":rows})))
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    };
    match result {
        Ok((message, data)) => answer(command, message, data, json_output, Exit::Ok),
        Err(error) => {
            let (exit, message) = match error.kind() {
                io::ErrorKind::AlreadyExists => (Exit::Failed, "That name already has a key."),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => (
                    Exit::Usage,
                    "Provide a valid policy file and pipe one key on standard input.",
                ),
                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound => (
                    Exit::NotAllowed,
                    "Run as root on an assigned credential proxy node.",
                ),
                _ => (
                    Exit::Failed,
                    "The credential proxy could not complete the command.",
                ),
            };
            answer(command, message, json!({}), json_output, exit)
        }
    }
}

/// Parse public policy and use a temporary zeroizing buffer for standard input.
fn key_add(state: &Path, matches: &ArgMatches) -> io::Result<()> {
    let name = matches
        .get_one::<String>("name")
        .ok_or(io::ErrorKind::InvalidInput)?;
    let policy = matches
        .get_one::<String>("policy_file")
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut policy_bytes = Vec::new();
    File::open(policy)?
        .take(MAX_POLICY + 1)
        .read_to_end(&mut policy_bytes)?;
    if policy_bytes.len() as u64 > MAX_POLICY || io::stdin().is_terminal() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let policy: KeyPolicy =
        serde_json::from_slice(&policy_bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    let capacity = usize::try_from(MAX_INPUT + 1).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let value = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(&bytes);
    let value = std::str::from_utf8(value).map_err(|_| io::ErrorKind::InvalidData)?;
    add_local_key(state, name, &policy, value)
}

/// Apply the local global switch without using any key bytes.
fn key_mode(state: &Path, matches: &ArgMatches) -> io::Result<()> {
    let name = matches
        .get_one::<String>("name")
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mode = match matches.get_one::<String>("mode").map(String::as_str) {
        Some("any") => HostMode::Any,
        Some("listed") => HostMode::Listed,
        Some("deny-all") => HostMode::DenyAll,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    set_local_mode(state, name, mode)
}

/// Emit the ordinary command envelope with public data only.
fn answer(
    command: &str,
    message: &str,
    data: serde_json::Value,
    json_output: bool,
    exit: Exit,
) -> ExitCode {
    let state = if exit == Exit::Ok {
        CommandState::Ready
    } else {
        CommandState::Failed
    };
    let body = data["uses"].as_array().map(|rows| {
        use std::fmt::Write as _;
        let mut lines = String::new();
        for row in rows {
            let account = row["account_name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .map_or_else(|| row["uid"].to_string(), str::to_owned);
            let label = row["node_name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .map_or_else(|| account.clone(), |node| format!("{account} on {node}"));
            let _ = writeln!(
                lines,
                "{}  {}  {}  {}  {}",
                row["time"].as_i64().unwrap_or(0),
                label,
                row["key_name"].as_str().unwrap_or("-"),
                row["host"].as_str().unwrap_or("-"),
                row["result"]
                    .as_str()
                    .map_or_else(|| row["result"].to_string(), str::to_owned),
            );
        }
        lines
    });
    let mut result = CommandResult::new(command, state, message, data);
    if let Some(body) = body {
        result = result.with_body(body);
    }
    emit(result, json_output, exit)
}

#[cfg(test)]
mod refusal_tests {
    //! Pins the credential proxy refusal on a machine without a root-run infraternal agent.

    /// The refusal names what is needed in words, explains why, and gives a step (#794).
    #[test]
    fn a_user_install_is_told_the_proxy_needs_a_root_install() {
        let result = super::no_system_agent("secrets log");
        assert_eq!(
            result.message,
            "The credential proxy needs the infraternal agent installed as a system (root) service."
        );
        assert!(!result.message.contains("Infraternal node"));
        assert!(
            result
                .details
                .as_deref()
                .is_some_and(|details| details.contains("a user install cannot hold them"))
        );
        assert_eq!(
            result.next,
            ["Run this on the machine marked as the credential proxy, as root."]
        );
    }
}
