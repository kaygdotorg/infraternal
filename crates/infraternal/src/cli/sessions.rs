//! Adapts shared session actions to the bounded local control socket and D303 envelope (#251).
use super::output::{CommandResult, CommandState, Exit, emit};
use clap::ArgMatches;
use infraternal_agent::automation::{Reply, validate_action};
use infraternal_plugin_api::ActionDefinition;
use serde_json::{Value, json};
use std::{io, path::PathBuf, process::ExitCode};

/// Dispatch a local session action and report actionable errors.
// Keep this cold adapter out of the shared top-level command dispatch.
#[inline(never)]
pub fn run(action: &ActionDefinition, matches: &ArgMatches, json_output: bool) -> ExitCode {
    if action.command == ["tmux"] {
        return super::tmux::run(matches, json_output);
    }
    let verb = action.command.get(1).map_or("list", String::as_str);
    let mut input = json!({});
    for (name, schema) in &action.input_schema.properties {
        if name == "state" {
            continue;
        }
        let value = match schema.schema_type {
            infraternal_plugin_api::JsonSchemaType::Integer => {
                matches.get_one::<i64>(name).map(|n| json!(n))
            }
            infraternal_plugin_api::JsonSchemaType::Array => matches
                .get_many::<String>(name)
                .map(|args| json!(args.collect::<Vec<_>>())),
            _ => matches.get_one::<String>(name).map(|s| json!(s)),
        };
        if let Some(value) = value {
            input[name] = value;
        }
    }
    let command = action.command.join(" ");
    let family = action.command.first().map_or("sessions", String::as_str);
    let action_id = format!("{family}.{verb}");
    if let Err(reply) = validate_action(&action_id, &input) {
        return output(&command, reply, json_output);
    }
    // Find the infraternal agent the way every other local command does: through the
    // installed unit, so a user install with its own state folder is found (#794), and a
    // failure names its reason. `sessions watch` streams from the same agent.
    let state = match crate::component_cli::agent_state(
        matches.get_one::<String>("state").map(PathBuf::from),
    ) {
        Ok(state) => state,
        Err(error) => return crate::component_cli::refuse(json_output, &command, true, &error),
    };
    if action_id == "sessions.watch" {
        return watch(&command, &input, &state, json_output);
    }
    let mut reply = match send(&state, &action_id, &input) {
        Ok(reply) => reply,
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => Reply {
            code: 2,
            message: "The session request is too large.".into(),
            next: "Send less text at a time.".into(),
            data: json!({}),
        },
        // Not running, no socket, wrong account, no answer: the shared refusal names which.
        Err(error) => return crate::component_cli::refuse(json_output, &command, true, &error),
    };
    if let Some(hint) = typo_hint(
        verb,
        input["target"].as_str(),
        input["last"].as_u64(),
        matches,
        json_output,
        &reply,
    ) {
        reply.next = hint;
    }
    output(&command, reply, json_output)
}

/// Send one validated request (`sessions.read`, `windows.open`, …) to this
/// account's infraternal agent and return its reply, with the fix to try when
/// the agent cannot be reached. `state` overrides the agent's state folder; without it the
/// agent is found like every local command finds it ([`crate::component_cli::agent_state`]).
pub(crate) fn request(state: Option<&String>, action_id: &str, input: &Value) -> Reply {
    let result = crate::component_cli::agent_state(state.map(PathBuf::from))
        .and_then(|state| send(&state, action_id, input));
    result.unwrap_or_else(|error: io::Error| {
        let code = match error.kind() {
            io::ErrorKind::InvalidInput => 2,
            io::ErrorKind::PermissionDenied => 3,
            _ => 5,
        };
        Reply { code,
            message: if code == 2 { "The session request is too large." } else { "The local infraternal agent could not accept this request." }.into(),
            next: "Use a saved session on this account and host; check that the infraternal agent is running, then list sessions before retrying.".into(),
            data: json!({}) }
    })
}

/// Send one validated request to the infraternal agent whose state folder is `state`.
///
/// # Errors
/// `InvalidInput` when the request is larger than one action may carry; otherwise the
/// error from reaching the agent, which callers turn into a refusal.
fn send(state: &std::path::Path, action_id: &str, input: &Value) -> io::Result<Reply> {
    let bytes = serde_json::to_vec(input)?;
    if bytes.len() > infraternal_plugin_api::MAX_ACTION_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut reply = None;
    infraternal_agent::block_on_io(
        &runtime,
        Box::pin(async {
            reply = Some(execute(state, action_id, input, &bytes).await?);
            Ok(())
        }),
    )?;
    reply.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Follow a session read-only (`sessions watch`). People see the session's
/// readable text as it arrives, with terminal controls removed so watching can
/// never drive this terminal; `--json` prints one envelope per chunk, each
/// carrying the raw text and the cursor to continue from.
fn watch(command: &str, input: &Value, state: &std::path::Path, json_output: bool) -> ExitCode {
    use std::io::Write as _;
    let mut last = None;
    let mut visible = infraternal_agent::automation::Visible::new();
    let result = (|| {
        let bytes = serde_json::to_vec(input)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        infraternal_agent::block_on_io(
            &runtime,
            Box::pin(infraternal_agent::plugin_control::stream(
                state,
                "sessions.watch",
                &bytes,
                |json| {
                    let Ok(reply) = Reply::decode(&json) else {
                        return false;
                    };
                    if reply.code != 0 {
                        last = Some(reply);
                        return false;
                    }
                    if !json_output && let Some(text) = reply.data["text"].as_str() {
                        let mut shown = String::new();
                        visible.push(text.as_bytes(), &mut shown);
                        let mut out = io::stdout().lock();
                        let _ = out.write_all(shown.as_bytes());
                        let _ = out.flush();
                    }
                    if reply.data["ended"].as_bool().unwrap_or(true) {
                        last = Some(reply);
                        return false;
                    }
                    if json_output {
                        let _ = output(command, reply, true);
                    }
                    true
                },
            )),
        )
    })();
    let reply = match (result, last) {
        (_, Some(reply)) => reply,
        (Ok(()), None) => Reply {
            code: 5,
            message: "The infraternal agent stopped the watch.".into(),
            next: "Check that the infraternal agent is running, then watch again.".into(),
            data: json!({}),
        },
        (Err(_), None) => Reply {
            code: 5,
            message: "The local infraternal agent could not accept this request.".into(),
            next: "Run this from a saved session on this host and account, and check that the infraternal agent is running.".into(),
            data: json!({}),
        },
    };
    let mut reply = reply;
    if !json_output && reply.code == 0 {
        // The text was already printed as it arrived.
        reply.data = json!({});
    }
    output(command, reply, json_output)
}

/// Offer a copyable read, or a target to confirm before repeating a write.
fn typo_hint(
    verb: &str,
    original_target: Option<&str>,
    last: Option<u64>,
    matches: &ArgMatches,
    json_output: bool,
    reply: &Reply,
) -> Option<String> {
    if reply.code != 4 {
        return None;
    }
    let suggestion = reply.data["suggested_session"].as_str()?;
    let (machine, _) = original_target?.split_once(':')?;
    let target = format!("{machine}:{suggestion}");
    if verb != "read" {
        return Some(format!(
            "Confirm that {target} is the intended session before retrying."
        ));
    }
    let mut args = vec!["infraternal"];
    if json_output {
        args.push("--json");
    }
    args.push("sessions");
    let state_argument;
    if let Some(state) = matches.get_one::<String>("state") {
        state_argument = format!("--state={state}");
        args.push(&state_argument);
    }
    let last = last?.to_string();
    args.extend(["read", "--last", &last]);
    if target.starts_with('-') {
        args.push("--");
    }
    args.push(&target);
    Some(
        args.into_iter()
            .map(retry_argument)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Keep literal controls out of the diagnostic while preserving the copied shell argument.
fn retry_argument(argument: &str) -> String {
    if !argument.chars().any(char::is_control) {
        return infraternal_plugin_api::present::shell_quote(argument);
    }
    let escaped: String = argument
        .bytes()
        .flat_map(std::ascii::escape_default)
        .map(char::from)
        .collect();
    format!("$'{escaped}'")
}

/// Prints a reply as the CLI's version-1 envelope (`--json`) or as text, with its D303 exit code.
pub(crate) fn output(command: &str, reply: Reply, json_output: bool) -> ExitCode {
    let exit = match reply.code {
        0 => Exit::Ok,
        2 => Exit::Usage,
        3 => Exit::NotAllowed,
        4 => Exit::NotFound,
        5 => Exit::Unreachable,
        6 => Exit::Partial,
        _ => Exit::Failed,
    };
    let state = if reply.code == 0 {
        CommandState::Ready
    } else {
        CommandState::Failed
    };
    let body = pretty(&reply.data);
    // A `windows` change says everything in its message ("Opened side beside your window.",
    // "Queued, …"); its `queued` flag is for scripts, so people do not see it as a field.
    let data = if !json_output && body.is_empty() && command.starts_with("windows") {
        json!({})
    } else {
        reply.data
    };
    let mut result = CommandResult::new(command, state, reply.message, data).with_body(body);
    if !reply.next.is_empty() {
        result = result.with_next_step(reply.next);
    }
    emit(result, json_output, exit)
}
/// The human body of a reply: session text with controls escaped, session rows or window rows.
fn pretty(data: &Value) -> String {
    // Retained terminal output is data. Escape control bytes in human output so
    // merely reading it cannot send terminal control sequences to this caller.
    if let Some(text) = data["text"].as_str() {
        let mut output = String::with_capacity(text.len());
        for character in text.chars() {
            if character.is_control() && !matches!(character, '\n' | '\t') {
                output.extend(character.escape_default());
            } else {
                output.push(character);
            }
        }
        return output;
    }
    if let Some(rows) = data["sessions"].as_array() {
        return rows
            .iter()
            .map(|row| {
                format!(
                    "local:{}  {}",
                    row["name"].as_str().unwrap_or(""),
                    row["id"].as_str().unwrap_or("")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    if let Some(matched) = data["matched"].as_str() {
        return format!("matched  {}", pretty(&json!({"text": matched})));
    }
    if let Some(rows) = data["windows"].as_array() {
        // Window titles come from the device; escape controls like session text.
        return rows
            .iter()
            .map(|row| {
                let mark = if row["focused"].as_bool() == Some(true) {
                    "*"
                } else {
                    " "
                };
                let title = pretty(&json!({"text": row["title"].as_str().unwrap_or("")}));
                format!(
                    "{mark} {:<12} {:<10} {title}",
                    pretty(&json!({"text": row["place"].as_str().unwrap_or("")})),
                    pretty(&json!({"text": row["kind"].as_str().unwrap_or("")})),
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    if let Some(row) = data.get("session").filter(|row| row.is_object()) {
        return format!("local:{}", row["name"].as_str().unwrap_or(""));
    }
    String::new()
}

/// The transport stays bounded while a list can contain any number of sessions.
async fn execute(
    state: &std::path::Path,
    action: &str,
    input: &Value,
    bytes: &[u8],
) -> io::Result<Reply> {
    let bytes = infraternal_agent::plugin_control::call(state, action, bytes).await?;
    let mut reply = Reply::decode(&bytes)?;
    if action != "sessions.list" || reply.code != 0 {
        return Ok(reply);
    }
    let mut rows = reply.data["sessions"]
        .as_array()
        .cloned()
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut previous = String::new();
    while let Some(after) = reply.data["next_after"].as_str().map(str::to_owned) {
        if after <= previous {
            return Err(io::ErrorKind::InvalidData.into());
        }
        previous.clone_from(&after);
        let mut page = input.clone();
        page["after"] = json!(after);
        let result =
            infraternal_agent::plugin_control::call(state, action, &serde_json::to_vec(&page)?)
                .await;
        let next = result.and_then(|bytes| Reply::decode(&bytes));
        match next {
            Ok(next) if next.code == 0 => {
                rows.extend(
                    next.data["sessions"]
                        .as_array()
                        .ok_or(io::ErrorKind::InvalidData)?
                        .iter()
                        .cloned(),
                );
                reply = next;
            }
            _ => {
                reply.code = 6;
                reply.message = "Only part of the session list could be read.".into();
                reply.next =
                    "Check the infraternal agent connection, then run infraternal sessions again."
                        .into();
                break;
            }
        }
    }
    // Keep the daemon's stable ID/page order; a second name sort would repeat
    // sorting machinery and disrupt the ordering of partial and complete lists.
    reply.data = json!({"sessions": rows});
    Ok(reply)
}
