//! Adapts shared session actions to the bounded local control socket and D303 envelope (#251).
use super::output::{CommandResult, CommandState, Exit, emit};
use clap::ArgMatches;
use infraternal_agent::automation::{Reply, validate};
use infraternal_plugin_api::ActionDefinition;
use serde_json::{Value, json};
use std::{io, path::PathBuf, process::ExitCode};

/// Dispatch a local session action and report actionable errors.
// Keep this cold adapter out of the shared top-level command dispatch.
#[inline(never)]
pub fn run(action: &ActionDefinition, matches: &ArgMatches, json_output: bool) -> ExitCode {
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
    if let Err(reply) = validate(verb, &input) {
        return output(&command, reply, json_output);
    }
    let result = (|| {
        let state = infraternal_agent::sessions::state_path(
            matches.get_one::<String>("state").map(PathBuf::from),
        )?;
        let bytes = serde_json::to_vec(&input)?;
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
                reply = Some(execute(&state, verb, &input, &bytes).await?);
                Ok(())
            }),
        )?;
        reply.ok_or_else(|| io::ErrorKind::InvalidData.into())
    })();
    let mut reply = result.unwrap_or_else(|error: io::Error| {
        let code = match error.kind() {
            io::ErrorKind::InvalidInput => 2,
            io::ErrorKind::PermissionDenied => 3,
            _ => 5,
        };
        Reply { code,
            message: if code == 2 { "The session request is too large." } else { "The local infraternal agent could not accept this request." }.into(),
            next: "Use a saved session on this account and machine; check that the infraternal agent is running, then list sessions before retrying.".into(),
            data: json!({}) }
    });
    if let Some(retry) = corrected_command(verb, &input, matches, json_output, &reply) {
        reply.next = retry;
    }
    output(&command, reply, json_output)
}

/// Rebuild the failed invocation with the suggested session and the original CLI options.
fn corrected_command(
    verb: &str,
    input: &Value,
    matches: &ArgMatches,
    json_output: bool,
    reply: &Reply,
) -> Option<String> {
    if reply.code != 4 {
        return None;
    }
    let suggestion = reply.data["suggested_session"].as_str()?;
    let (machine, _) = input["target"].as_str()?.split_once(':')?;
    let target = format!("{machine}:{suggestion}");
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
    args.push(verb);
    let last;
    if verb == "read" {
        last = input["last"].as_u64()?.to_string();
        args.extend(["--last", &last]);
    }
    let target_needs_separator = target.starts_with('-');
    if target_needs_separator {
        args.push("--");
    }
    args.push(&target);
    if verb == "send" {
        let text = input["text"].as_str()?;
        if text.starts_with('-') && !target_needs_separator {
            args.push("--");
        }
        args.push(text);
    }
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
        return crate::shell_quote(argument);
    }
    let escaped: String = argument
        .bytes()
        .flat_map(std::ascii::escape_default)
        .map(char::from)
        .collect();
    format!("$'{escaped}'")
}

fn output(command: &str, reply: Reply, json_output: bool) -> ExitCode {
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
    let mut result = CommandResult::new(command, state, reply.message, reply.data).with_body(body);
    if !reply.next.is_empty() {
        result = result.with_next_step(reply.next);
    }
    emit(result, json_output, exit)
}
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
    if let Some(row) = data.get("session") {
        return format!("local:{}", row["name"].as_str().unwrap_or(""));
    }
    String::new()
}

/// The transport stays bounded while a list can contain any number of sessions.
async fn execute(
    state: &std::path::Path,
    verb: &str,
    input: &Value,
    bytes: &[u8],
) -> io::Result<Reply> {
    let action = format!("sessions.{verb}");
    let bytes = infraternal_agent::plugin_control::call(state, &action, bytes).await?;
    let mut reply = Reply::decode(&bytes)?;
    if verb != "list" || reply.code != 0 {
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
            infraternal_agent::plugin_control::call(state, &action, &serde_json::to_vec(&page)?)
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
