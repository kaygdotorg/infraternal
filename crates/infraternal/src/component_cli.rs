//! Runs node component commands against the local infraternal agent and presents the reply in the shared envelope [16,198,202], #239.
//!
//! Commands come from plugin declarations; this module knows no plugin fields. The plugin
//! presents its own reply (`present`), and the answer, the aligned text and the JSON data
//! all come from that one presentation.
use clap::ArgMatches;
use infraternal_plugin_api::{
    ActionDefinition, JsonSchema, JsonSchemaType, PluginRegistry,
    present::{Presented, Tone},
};
use serde_json::{Value, json};
use std::{
    io::{self, IsTerminal as _, Read},
    path::PathBuf,
    process::ExitCode,
};

use crate::cli::output::{CommandResult, CommandState, Exit, RenderOptions, emit, print};

/// Causes that happen before any call to the infraternal agent, tagged inside the `io::Error` so
/// [`refuse`] can say what really went wrong instead of blaming a reply that never came.
#[derive(Debug)]
enum Cause {
    /// No usable runtime directory: `XDG_RUNTIME_DIR` is unset or not private to this account.
    NoRuntimeDirectory,
    /// The installed root unit or one of its drop-ins cannot safely choose the control socket.
    UntrustedSystemUnit,
    /// The input given on standard input is not accepted.
    BadInput,
}

impl std::fmt::Display for Cause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoRuntimeDirectory => "no usable runtime directory",
            Self::UntrustedSystemUnit => "the installed system unit source is not trusted",
            Self::BadInput => "input not accepted",
        })
    }
}

impl std::error::Error for Cause {}

/// Call a declared component action through the installed infraternal agent's control socket and present its reply.
pub(crate) fn run_action(
    action: &infraternal_plugin_api::ActionDefinition,
    arguments: &ArgMatches,
    json_output: bool,
) -> ExitCode {
    let definition = action;
    let command = definition.command.join(" ");
    let accepts_state = definition.input_schema.properties.contains_key("state");
    let Some(action) = action.hosted else {
        return ExitCode::FAILURE;
    };
    let Ok(registry) =
        infraternal_agent::plugins::registry(infraternal_agent::plugins::ExecutionMode::Embedded)
    else {
        return ExitCode::FAILURE;
    };
    let result = (|| {
        let mut action_exit = Exit::Ok;
        // Each component declares the shared options it accepts. Clap rejects
        // lookups for options outside that command's schema.
        let properties = &definition.input_schema.properties;
        let reads_stdin =
            properties.contains_key("input_stdin") && arguments.get_flag("input_stdin");
        let mut input = if reads_stdin {
            let mut bytes = Vec::new();
            io::stdin()
                .take((infraternal_plugin_api::MAX_ACTION_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > infraternal_plugin_api::MAX_ACTION_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, Cause::BadInput));
            }
            serde_json::from_slice(&bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, Cause::BadInput))?
        } else {
            json!({})
        };
        add_cli_values(definition, arguments, &mut input)?;
        let explicit_state = accepts_state
            .then(|| arguments.get_one::<String>("state"))
            .flatten()
            .map(PathBuf::from);
        let state = agent_state(explicit_state)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        // Share the startup reactor instead of generating another poll loop [243].
        infraternal_agent::block_on_io(
            &runtime,
            Box::pin(async {
                action_exit =
                    execute(&state, &registry, &command, action.id, input, json_output).await?;
                Ok(())
            }),
        )?;
        Ok(action_exit)
    })();
    match result {
        Ok(exit) => ExitCode::from(exit.code()),
        Err(error) => refuse(json_output, &command, accepts_state, &error),
    }
}

/// Find the control folder of this machine's running infraternal agent.
///
/// An explicit `--state` wins. Otherwise root uses the trusted system unit, and any other
/// account reads its own installed user unit, so a user install whose service runs with
/// its own `--state` folder is found too. Every local command uses this, so they all find
/// the same infraternal agent (#794: `sessions` used to look only in the runtime folder).
/// A failure carries a [`Cause`] that [`refuse`] turns into a plain reason.
pub(crate) fn agent_state(explicit: Option<PathBuf>) -> io::Result<PathBuf> {
    action_state(
        explicit,
        &infraternal_status::Roots::detect(),
        nix::unistd::Uid::effective().is_root(),
    )
    .map_err(|error| {
        if error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<Cause>())
            .is_some()
        {
            error
        } else {
            io::Error::new(io::ErrorKind::NotFound, Cause::NoRuntimeDirectory)
        }
    })
}

/// Resolve the local control runtime, keeping an explicit operator selection authoritative.
///
/// Every local command that talks to the running infraternal agent uses this, so a user
/// service installed with its own `--state` directory is found the same way for every
/// command (#795: `sessions` used to look only in the default runtime directory).
pub(crate) fn action_state(
    explicit: Option<PathBuf>,
    roots: &infraternal_status::Roots,
    root: bool,
) -> io::Result<PathBuf> {
    if explicit.is_some() {
        return infraternal_agent::sessions::state_path(explicit);
    }
    if root {
        let state = infraternal_status::trusted_system_agent_state(roots).map_err(|_| {
            io::Error::new(io::ErrorKind::PermissionDenied, Cause::UntrustedSystemUnit)
        })?;
        if let Some(state) = state {
            return Ok(state);
        }
        return infraternal_agent::sessions::state_path(None);
    }
    // Non-root discovery reads the user's installed unit without system ownership assumptions.
    let status =
        infraternal_status::probe(roots, &[], &|_, _| infraternal_status::Activity::Unknown);
    if let Some(state) = status.units.into_iter().find_map(|(unit, _)| {
        (unit.scope == infraternal_status::Scope::User
            && unit.kind == infraternal_status::Kind::Agent
            && unit.name == "infraternal-agent.service")
            .then_some(unit.state)
            .flatten()
    }) {
        return Ok(state);
    }
    infraternal_agent::sessions::state_path(None)
}

/// Map stable D303 component errors to their process exit behavior.
#[must_use]
pub(crate) fn component_error_exit(code: &str) -> Option<Exit> {
    match code {
        "failed" => Some(Exit::Failed),
        "usage" => Some(Exit::Usage),
        "not_allowed" => Some(Exit::NotAllowed),
        "missing" | "not_found" => Some(Exit::NotFound),
        "unreachable" | "component_down" => Some(Exit::Unreachable),
        "partial" => Some(Exit::Partial),
        _ => None,
    }
}

fn component_error_result(command: &str, value: &Value) -> Option<(CommandResult<Value>, Exit)> {
    let code = value.get("error")?.get("code")?.as_str()?;
    let exit = component_error_exit(code).unwrap_or(Exit::Failed);
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .filter(|message| !message.trim().is_empty())
        .unwrap_or("The component action could not be completed.");
    let data = value.get("data").cloned().unwrap_or_else(|| json!({}));
    Some((
        CommandResult::new(command, CommandState::Failed, message, data).with_error_code(code),
        exit,
    ))
}

#[cfg(test)]
#[path = "component_cli_tests.rs"]
mod tests;

/// Say which of the possible causes it was, and the one thing to do about it.
pub(crate) fn refuse(
    json_output: bool,
    command: &str,
    accepts_state: bool,
    error: &io::Error,
) -> ExitCode {
    if error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<infraternal_agent::plugin_control::ActionRefused>())
        .is_some()
    {
        return refused_action(json_output, command, user_service());
    }
    let cause = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Cause>());
    let (message, why, next, exit) = match (cause, error.kind()) {
        (Some(Cause::NoRuntimeDirectory), _) => (
            "The infraternal agent's runtime directory could not be found.",
            "XDG_RUNTIME_DIR is not set, or it is not a private directory of this account.",
            if accepts_state {
                "Run this command in a login session of the account that runs the infraternal agent, or pass --state."
            } else {
                "Run this command in a login session of the account that runs the infraternal agent."
            },
            Exit::Unreachable,
        ),
        (Some(Cause::UntrustedSystemUnit), _) => (
            "The installed infraternal agent unit cannot be trusted.",
            "A system unit file, drop-in, or part of its path is not root-owned and protected from group or other writes.",
            "Check the system unit and its drop-ins, then run this command again.",
            Exit::NotAllowed,
        ),
        (Some(Cause::BadInput), _) => (
            "The input given on standard input was not accepted.",
            "It is too large or is not the JSON this command reads.",
            "infraternal skill",
            Exit::Usage,
        ),
        (None, io::ErrorKind::NotFound) => (
            "The infraternal agent on this host is not running.",
            "No socket was found in the infraternal agent's runtime directory.",
            "infraternal status",
            Exit::Unreachable,
        ),
        (None, io::ErrorKind::ConnectionRefused) => (
            "The infraternal agent on this host is not running.",
            "Its socket is there, but nothing answers on it.",
            "infraternal status",
            Exit::Unreachable,
        ),
        (None, io::ErrorKind::PermissionDenied) => (
            "This account is not allowed to use the infraternal agent here.",
            "The infraternal agent answers only the account that runs it.",
            "Run this command as the account that runs the infraternal agent.",
            Exit::NotAllowed,
        ),
        (None, io::ErrorKind::TimedOut) => (
            "The infraternal agent did not answer in time.",
            "There was no reply within 5 seconds.",
            "infraternal status",
            Exit::Unreachable,
        ),
        (None, _) => (
            "The infraternal agent could not complete this request.",
            "It sent a reply this command does not understand.",
            "infraternal status",
            Exit::Failed,
        ),
    };
    let text = match (cause, error.kind()) {
        (None, io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
            "The infraternal agent isn't running on this host."
        }
        (None, io::ErrorKind::TimedOut) => "The infraternal agent didn't answer in 5 seconds.",
        (Some(Cause::NoRuntimeDirectory), _) => {
            "Couldn't find the infraternal agent for this account."
        }
        _ => message,
    };
    emit(
        CommandResult::new(command, CommandState::Failed, message, json!({}))
            .with_text_message(text)
            .with_details(why)
            .with_next_step(next),
        json_output,
        exit,
    )
}
/// Whether the infraternal agent this command talks to is a user service on Linux.
///
/// A non-root caller on Linux only ever reaches its own account's agent (see [`action_state`]),
/// and that agent cannot create network interfaces or change system policy (#795).
fn user_service() -> bool {
    cfg!(target_os = "linux") && !nix::unistd::Uid::effective().is_root()
}

/// Report a component action the running infraternal agent refused.
///
/// The control socket carries no reason, so this says what is known. On a Linux user service
/// `mesh up` fails because a user service cannot create the mesh interface; say so and name
/// the command that moves the install to the system service (#795). Anything else is a plain
/// refusal, not an account problem: the account check happens before the call.
fn refused_action(json_output: bool, command: &str, user_service: bool) -> ExitCode {
    let (message, why, next, exit) = refusal(command, user_service);
    emit(
        CommandResult::new(command, CommandState::Failed, message, json!({}))
            .with_details(why)
            .with_next_step(next),
        json_output,
        exit,
    )
}

/// The message, reason, next step and exit status for [`refused_action`].
fn refusal(command: &str, user_service: bool) -> (String, &'static str, String, Exit) {
    if user_service && command == "mesh up" {
        (
            infraternal_plugin_api::install_scope::needs_system_service("The mesh"),
            "Turning the mesh on creates a network interface, which needs root.",
            infraternal_plugin_api::install_scope::MOVE_TO_SYSTEM.to_owned(),
            Exit::NotAllowed,
        )
    } else {
        (
            "The infraternal agent refused this request.".to_owned(),
            "The component could not complete it; the infraternal agent's log has the reason.",
            "infraternal status".to_owned(),
            Exit::Failed,
        )
    }
}

async fn call(state: &std::path::Path, action: &str, input: &Value) -> io::Result<Vec<u8>> {
    let input = serde_json::to_vec(input).map_err(io::Error::other)?;
    infraternal_agent::plugin_control::call(state, action, &input).await
}

/// Map a plugin's presentation tone to the stable state used by CLI results.
fn state_of(presented: &Presented) -> CommandState {
    match presented.tone {
        Tone::Good => CommandState::Ready,
        Tone::Idle => CommandState::Stopped,
        Tone::Attention => CommandState::Pending,
        Tone::Failure => CommandState::Failed,
    }
}

/// Convert generated CLI matches into the action's typed JSON input. The action schema remains
/// the single source for both argument parsing and serialization.
pub(crate) fn add_cli_values(
    action: &ActionDefinition,
    matches: &ArgMatches,
    input: &mut Value,
) -> io::Result<()> {
    let values = input.as_object_mut().ok_or(io::ErrorKind::InvalidData)?;
    for (name, schema) in &action.input_schema.properties {
        if name == "input_stdin" || name == "state" {
            continue;
        }
        let value = match schema.schema_type {
            JsonSchemaType::Boolean => matches.get_flag(name).then_some(Value::Bool(true)),
            JsonSchemaType::Integer => matches.get_one::<i64>(name).map(|value| json!(value)),
            JsonSchemaType::Number => matches
                .get_one::<f64>(name)
                .and_then(|value| serde_json::Number::from_f64(*value))
                .map(Value::Number),
            JsonSchemaType::String => matches.get_one::<String>(name).map(|value| json!(value)),
            JsonSchemaType::Any | JsonSchemaType::Object => matches
                .get_one::<String>(name)
                .map(|value| parse_cli_value(schema, value))
                .transpose()?,
            JsonSchemaType::Array => {
                let Some(arguments) = matches.get_many::<String>(name) else {
                    continue;
                };
                let item_schema = schema.items.as_deref().ok_or(io::ErrorKind::InvalidData)?;
                Some(Value::Array(
                    arguments
                        .map(|value| parse_cli_value(item_schema, value))
                        .collect::<io::Result<Vec<_>>>()?,
                ))
            }
        };
        if let Some(value) = value {
            values.insert(name.clone(), value);
        }
    }
    Ok(())
}

/// Parse an argument as its declared JSON value and reject the wrong top-level shape.
fn parse_cli_value(schema: &JsonSchema, value: &str) -> io::Result<Value> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, Cause::BadInput);
    match schema.schema_type {
        JsonSchemaType::String => Ok(json!(value)),
        JsonSchemaType::Integer => value.parse::<i64>().map(Value::from).map_err(|_| invalid()),
        JsonSchemaType::Number => value
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .ok_or_else(invalid),
        JsonSchemaType::Boolean => value
            .parse::<bool>()
            .map(Value::Bool)
            .map_err(|_| invalid()),
        JsonSchemaType::Any | JsonSchemaType::Object | JsonSchemaType::Array => {
            let parsed: Value = serde_json::from_str(value).map_err(|_| invalid())?;
            let has_expected_shape = match schema.schema_type {
                JsonSchemaType::Object => parsed.is_object(),
                JsonSchemaType::Array => parsed.is_array(),
                _ => true,
            };
            has_expected_shape.then_some(parsed).ok_or_else(invalid)
        }
    }
}

/// Read every page of the component reply, then present one complete result.
async fn execute(
    state: &std::path::Path,
    registry: &PluginRegistry,
    command: &str,
    action: &str,
    mut input: Value,
    json_output: bool,
) -> io::Result<Exit> {
    let mut pages = None;
    loop {
        let output = call(state, action, &input).await?;
        let value: Value = serde_json::from_slice(&output).map_err(io::Error::other)?;
        let next_cursor = value
            .get("next_cursor")
            .filter(|cursor| !cursor.is_null())
            .cloned();
        if let Some(all_pages) = &mut pages {
            merge_page(all_pages, value)?;
        } else {
            pages = Some(value);
        }
        let Some(cursor) = next_cursor else {
            break;
        };
        let object = input.as_object_mut().ok_or(io::ErrorKind::InvalidData)?;
        if object.get("cursor") == Some(&cursor) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        object.insert("cursor".into(), cursor.clone());
    }

    let value = pages.ok_or(io::ErrorKind::InvalidData)?;
    if let Some((result, exit)) = component_error_result(command, &value) {
        let _ = emit(result, json_output, exit);
        return Ok(exit);
    }
    // Present and write only after every page succeeds, so the envelope describes the whole list.
    let output = serde_json::to_vec(&value).map_err(io::Error::other)?;
    // A write may show the current status of what it changed.
    let presentation = registry
        .human_status_action(action)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let shown = if let Some(presentation) = presentation {
        call(state, presentation, &json!({})).await?
    } else {
        output
    };
    let options = RenderOptions::detect(io::stdout().is_terminal());
    let width = options
        .usable_width()
        .saturating_sub(if options.terminal { 4 } else { 0 });
    let presented = registry
        .present(presentation.unwrap_or(action), &shown, width)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let mut result = CommandResult::new(
        command,
        state_of(&presented),
        presented.message.clone(),
        presented.data.clone(),
    )
    // A presenter's message and body are its whole text answer: an empty body means the
    // headline said it all, not "print `data` field by field" (#794).
    .with_exact_panel(presented.body.clone());
    let mesh_status = presentation.unwrap_or(action) == "mesh.status";
    let mesh_off = mesh_status && presented.data["state"].as_str() == Some("Off");
    // `mesh up` cannot succeed on a Linux user service, so its next step is the move (#795).
    if mesh_off && user_service() {
        let hint = infraternal_plugin_api::install_scope::needs_system_service("The mesh");
        let result = result
            .with_next_step(infraternal_plugin_api::install_scope::MOVE_TO_SYSTEM)
            .with_text_message("Mesh is off.")
            .with_text_next(vec![hint]);
        print(&result, json_output, false);
        return Ok(Exit::Ok);
    }
    for next in &presented.next {
        result = result.with_next_step(next.clone());
    }
    if mesh_status {
        result = match presented.data["state"].as_str() {
            Some("Off") => result
                .with_text_message("Mesh is off.")
                .with_text_next(vec!["Turn on mesh with infraternal mesh up.".to_owned()]),
            Some("Waiting") => result.with_text_message("Mesh is waiting for the server."),
            Some("Stopping") => result.with_text_next(vec![
                "Check whether mesh has stopped with infraternal mesh status.".to_owned(),
            ]),
            _ => result,
        };
    }
    print(&result, json_output, false);
    Ok(Exit::Ok)
}

/// Combine the array records from successive pages and retain the final page's metadata.
fn merge_page(all_pages: &mut Value, page: Value) -> io::Result<()> {
    let Value::Object(page) = page else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let Some(all_pages) = all_pages.as_object_mut() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    for (key, value) in page {
        match all_pages.entry(key) {
            serde_json::map::Entry::Vacant(entry) => {
                entry.insert(value);
            }
            serde_json::map::Entry::Occupied(mut entry) => match (entry.get_mut(), value) {
                (Value::Array(all), Value::Array(mut next)) => all.append(&mut next),
                (current, value) => *current = value,
            },
        }
    }
    Ok(())
}
