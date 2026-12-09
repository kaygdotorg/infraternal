//! Sends registered CLI actions to their signed-in server over bearer-only HTTPS [16][202][303].

use crate::{
    cli::output::{CommandResult, CommandState, Exit, RenderOptions, emit},
    sign_in,
};
use clap::ArgMatches;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderValue},
};
use infraternal_plugin_api::authority::{SURFACE_HEADER, Surface};
use serde_json::{Value, json};
use std::{
    collections::HashSet, fmt::Write as _, io::IsTerminal as _, pin::Pin, process::ExitCode,
    time::Duration,
};
use tokio::net::TcpStream;
use url::Url;
use zeroize::Zeroizing;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
/// Local transport for the scoped add-host command.
#[cfg(feature = "ssh")]
#[path = "client_host_setup.rs"]
mod client_host_setup;
/// The no-echo terminal prompt, shared with `infraternal agent move-to-system` (#795), whose driver needs both features.
#[cfg(all(feature = "release", feature = "ssh"))]
pub(crate) use client_host_setup::prompt_tty;
/// A governed action may download and verify a release; wait a little longer than the server does.
#[cfg(feature = "release")]
const GOVERNED_TIMEOUT: Duration = Duration::from_secs(160);
const MAX_RESPONSE: usize = 256 * 1024;
const MAX_DIAGNOSTIC: usize = 16 * 1024;
const MAX_HOST_PAGES: usize = 24;

/// Why a server action failed, ready for the shared result envelope.
struct ActionFailure {
    exit: Exit,
    message: String,
    details: Option<String>,
    /// The one command or step that fixes it, when there is one to give.
    next: Option<String>,
    data: Value,
}

impl ActionFailure {
    /// A failure with its exit code and message, and no details or next step yet.
    fn new(exit: Exit, message: impl Into<String>) -> Self {
        Self {
            exit,
            message: message.into(),
            details: None,
            next: None,
            data: json!({}),
        }
    }

    /// Attach the server's safe details for the command result.
    fn with_details(mut self, details: impl Into<String>, data: Value) -> Self {
        self.details = Some(details.into());
        self.data = data;
        self
    }
}

/// Display the shared explanation and the reviewed pairs in server order.
fn access_points(data: &Value) -> String {
    let detail = data["points"].as_array().into_iter().flatten();
    let impact = data["pairs"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|pair| pair["points"].as_array().into_iter().flatten());
    let points = detail
        .chain(impact)
        .filter_map(|point| point["text"].as_str())
        .map(|text| format!("• {text}"))
        .collect::<Vec<_>>()
        .join("\n");
    if points.is_empty() {
        return serde_json::to_string_pretty(data).unwrap_or_default();
    }
    let mut body = points;
    if data["complete"] == false {
        body.push_str("\nThe preview is incomplete. Refresh the review.");
    }
    if data["next_cursor"].is_object() {
        use std::fmt::Write as _;
        let _ = write!(body, "\nContinue with cursor {}", data["next_cursor"]);
    }
    body
}

/// Run one hosted action with the key selected through the existing private credential store.
// Keep key selection, scope enforcement and result emission in one entry path.
pub fn run(
    action: &infraternal_plugin_api::ActionDefinition,
    matches: &ArgMatches,
    json_output: bool,
) -> ExitCode {
    let command = action.command.join(" ");
    let Some(definition) = action.hosted else {
        return emit_failure(
            &command,
            ActionFailure::new(
                Exit::NotAllowed,
                "This command is not available through a server key.",
            ),
            json_output,
        );
    };
    let server_override = matches
        .get_one::<String>("server_override")
        .map(String::as_str);
    let credential = match sign_in::load_api_credential(server_override) {
        Ok(credential) => credential,
        Err(error) => {
            // Name the server the person meant: the one they passed, or the one this
            // machine joined. A placeholder such as `<server>` leaves them guessing.
            let server = named_server(server_override);
            return emit_failure(
                &command,
                credential_failure(error, server.as_deref()),
                json_output,
            );
        }
    };
    let Some(scope) = definition.api_scope else {
        return emit_failure(
            &command,
            ActionFailure::new(Exit::NotAllowed, "This action has no API-key scope."),
            json_output,
        );
    };
    if !credential.scopes.iter().any(|granted| granted == scope) {
        return emit_failure(
            &command,
            ActionFailure::new(
                Exit::NotAllowed,
                format!(
                    "This device key does not include {scope}. Run `infraternal sign-in {} --scope {scope}` and approve with your passkey.",
                    credential.server
                ),
            ),
            json_output,
        );
    }
    let Ok(server) = Url::parse(&credential.server) else {
        return emit_failure(
            &command,
            ActionFailure::new(
                Exit::Usage,
                "The saved server address is invalid. Run sign-in again with an HTTPS origin.",
            ),
            json_output,
        );
    };
    let input = match command_input(definition, matches) {
        Ok(input) => input,
        Err(failure) => return emit_failure(&command, failure, json_output),
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return emit_failure(
            &command,
            ActionFailure::new(
                Exit::Failed,
                "The command could not start its network runtime.",
            ),
            json_output,
        );
    };
    let result = crate::block_on(
        &runtime,
        dispatch(definition, &server, &credential.api_key, input, json_output),
    );
    crate::block_on(&runtime, follow_move(&server, &credential.api_key));
    match result {
        Ok(data) => {
            let data = scrub_value(data, credential.api_key.as_str());
            let body = if definition.id == "people.invite.request" && !json_output {
                let link = data["link"].as_str().unwrap_or_default();
                let qr = sign_in::terminal_qr(link).unwrap_or_default();
                Some(format!("{link}\n\n{qr}"))
            } else if definition.id == "keys.list" && !json_output {
                Some(key_list_body(
                    &data,
                    RenderOptions::detect(std::io::stdout().is_terminal()),
                ))
            } else if !json_output
                && matches!(definition.id, "mesh.rule.explain" | "mesh.rule.preview")
            {
                Some(access_points(&data))
            } else if !json_output && definition.id == "remote.host.list" {
                Some(host_list_body(
                    &data,
                    unix_now(),
                    RenderOptions::detect(std::io::stdout().is_terminal()),
                ))
            } else if !json_output && definition.id == "people.list" {
                Some(people_body(
                    &data,
                    unix_now(),
                    RenderOptions::detect(std::io::stdout().is_terminal()),
                ))
            } else {
                None
            };
            // The admin-window headline already states the window; printing `data` under it
            // would only repeat `admin_window_minutes` as a raw row (#794).
            let headline_only = matches!(
                definition.id,
                "security.admin-window.read" | "security.admin-window.update"
            );
            let message = match definition.id {
                "remote.host.list" => host_list_message(&data),
                "people.list" => people_message(&data),
                "security.admin-window.read" | "security.admin-window.update" => {
                    admin_window_message(&data, definition.id)
                }
                "keys.list" if data["keys"].as_array().is_some_and(Vec::is_empty) => {
                    "No API keys.".to_owned()
                }
                "keys.revoke" if data["dry_run"] == true => "Key revocation reviewed.".to_owned(),
                "keys.revoke" if data["revoked"] == true => format!(
                    "Revoked {}.",
                    terminal_safe(data["device"].as_str().unwrap_or("the key")),
                ),
                "keys.revoke" => "This key no longer works.".to_owned(),
                _ if data["dry_run"] == true => {
                    "Dry run: nothing was changed. Run it again without --dry-run to apply."
                        .to_owned()
                }
                _ => success_message(definition.id).to_owned(),
            };
            let next_cursor = data["next_cursor"].as_i64();
            let result = CommandResult::new(&command, CommandState::Ready, message, data);
            let result = if let ("keys.list", Some(cursor)) = (definition.id, next_cursor) {
                let server_arg = server_override
                    .map_or_else(String::new, |server| format!(" --server {server}"));
                result.with_next_step(format!(
                    "infraternal keys list --after {cursor}{server_arg}"
                ))
            } else {
                result
            };
            let result = if let Some(body) = body {
                result.with_body(body)
            } else if headline_only {
                result.with_exact_panel(String::new())
            } else {
                result
            };
            emit(result, json_output, Exit::Ok)
        }
        Err(mut failure) => {
            #[cfg(feature = "ssh")]
            if failure.exit == Exit::Interrupted {
                client_host_setup::interrupted(&command, json_output);
            }
            // Shared refusals such as "your key expired … `infraternal sign-in <server>`"
            // cannot know the server; this one does, so the step can be copied as is (#794).
            let server = terminal_safe(&credential.server);
            failure.message = failure.message.replace("<server>", &server);
            emit_failure(
                &command,
                scrub_failure(failure, credential.api_key.as_str()),
                json_output,
            )
        }
    }
}

/// The server a person means: the one passed with `--server`, or else the one this machine joined.
fn named_server(server_override: Option<&str>) -> Option<String> {
    server_override
        .map(str::to_owned)
        .or_else(|| infraternal_status::joined_server(&infraternal_status::Roots::detect()))
}

/// Say why no server key could be used, naming `server` (the one asked for, or the one this
/// machine joined) so the next step can be copied as is.
fn credential_failure(error: sign_in::ApiCredentialError, server: Option<&str>) -> ActionFailure {
    match error {
        sign_in::ApiCredentialError::Missing => {
            let (message, next) = match server.map(terminal_safe) {
                Some(server) => (
                    format!(
                        "This device is not signed in to {server}. Sign in once and approve with your passkey."
                    ),
                    format!("infraternal sign-in {server}"),
                ),
                None => (
                    "This device is not signed in to a server. Sign in once and approve with your passkey."
                        .to_owned(),
                    "infraternal sign-in https://<your server>".to_owned(),
                ),
            };
            let mut failure = ActionFailure::new(Exit::NotAllowed, message);
            failure.next = Some(next);
            failure
        }
        sign_in::ApiCredentialError::Ambiguous => ActionFailure::new(
            Exit::Usage,
            "More than one server key is stored. Add `--server https://…` to choose one.",
        ),
        sign_in::ApiCredentialError::InvalidServer => ActionFailure::new(
            Exit::Usage,
            "Use an HTTPS server origin with `--server`, for example `--server https://ssh.kayg.org`.",
        ),
        sign_in::ApiCredentialError::UnsafeStorage => ActionFailure::new(
            Exit::Failed,
            "The saved server key could not be read safely. Check the private CLI credential directory.",
        ),
    }
}

/// Decode CLI arguments into the input expected by the shared hosted action.
fn command_input(
    action: infraternal_plugin_api::ActionDef,
    matches: &ArgMatches,
) -> Result<Value, ActionFailure> {
    match action.id {
        "server.status" | "sessions.list" | "people.list" | "security.admin-window.read" => {
            Ok(json!({}))
        }
        "security.admin-window.update" => {
            let minutes = matches
                .get_one::<i64>("minutes")
                .copied()
                .filter(|&minutes| infraternal_plugin_api::valid_admin_window_minutes(minutes))
                .ok_or_else(|| {
                    ActionFailure::new(Exit::Usage, "Use a whole number of minutes from 5 to 1440.")
                })?;
            Ok(json!({"admin_window_minutes":minutes}))
        }
        "keys.list" => Ok(matches
            .get_one::<i64>("after")
            .map_or_else(|| json!({}), |after| json!({"after": after}))),
        "keys.revoke" => {
            let id = matches
                .get_one::<String>("id")
                .filter(|id| {
                    infraternal_plugin_api::is_api_key_id(id)
                        || infraternal_plugin_api::is_join_key_id(id)
                })
                .ok_or_else(|| {
                    ActionFailure::new(Exit::Usage, "Choose a key ID from `infraternal keys list`.")
                })?;
            Ok(json!({
                "id": id,
                "yes": matches.get_flag("yes"),
                "dry_run": matches.get_flag("dry_run"),
            }))
        }
        "mesh.rule.explain" | "mesh.rule.preview" => matches
            .get_one::<String>("request")
            .and_then(|input| serde_json::from_str(input).ok())
            .ok_or_else(|| {
                ActionFailure::new(Exit::Usage, "Enter the access action input as JSON.")
            }),
        "people.invite.request"
        | "people.role.request"
        | "people.cancel.request"
        | "people.remove.request" => people_input(action.id, matches),
        #[cfg(feature = "plugin-secrets")]
        "secrets.proxy.grant.request"
        | "secrets.proxy.grant.revoke"
        | "secrets.proxy.mark"
        | "secrets.proxy.unmark" => proxy_input(action.id, matches),
        "remote.host.list" => Ok(json!({
            "after": matches.get_one::<String>("after").cloned(),
        })),
        "remote.host.remove" | "remote.host.forget" => {
            let raw = matches
                .get_one::<String>("host_id")
                .map_or("", String::as_str);
            // An ID goes to the server as is; a name is looked up in `hosts list` by
            // `dispatch` first, because the server's removal takes only IDs (#794).
            let host = if let Ok(id) = uuid::Uuid::parse_str(raw) {
                json!({"host_id": id})
            } else if is_host_name(raw) {
                json!({"host_name": raw})
            } else {
                return Err(ActionFailure::new(
                    Exit::Usage,
                    "Name the host by its name or ID from `infraternal hosts list`.",
                ));
            };
            let mut input = host;
            input["dry_run"] = json!(matches.get_flag("dry_run"));
            input["yes"] = json!(matches.get_flag("yes"));
            Ok(input)
        }
        "ssh.start" => {
            #[cfg(feature = "ssh")]
            {
                let address = matches
                    .get_one::<String>("address")
                    .map(String::as_str)
                    .ok_or_else(|| {
                        ActionFailure::new(Exit::Usage, "Provide an SSH address such as kayg@host.")
                    })?;
                infraternal_plugin_ssh::model::Destination::parse(address).map_err(|_| {
                    ActionFailure::new(
                        Exit::Usage,
                        "Use a valid SSH address such as kayg@host[:port].",
                    )
                })?;
                let root = matches.get_flag("root");
                Ok(json!({"address":address,"root":root}))
            }
            #[cfg(not(feature = "ssh"))]
            {
                let _ = matches;
                Err(ActionFailure::new(
                    Exit::NotAllowed,
                    "Host setup is not enabled in this build.",
                ))
            }
        }
        _ => Err(ActionFailure::new(
            Exit::NotAllowed,
            "This shared action is not available through the hosted CLI adapter.",
        )),
    }
}

/// Decode exactly one named People change into the server's approval request.
fn people_input(action: &str, matches: &ArgMatches) -> Result<Value, ActionFailure> {
    let username = matches
        .get_one::<String>("username")
        .ok_or_else(|| ActionFailure::new(Exit::Usage, "Provide the person's username."))?;
    let value = match action {
        "people.invite.request" => {
            json!({"kind":"invite","username":username,"role":if matches.get_flag("admin") { "admin" } else { "member" }})
        }
        "people.role.request" => {
            let role = matches
                .get_one::<String>("role")
                .map(String::as_str)
                .filter(|role| matches!(*role, "admin" | "member"))
                .ok_or_else(|| {
                    ActionFailure::new(Exit::Usage, "Use admin or member for the new role.")
                })?;
            json!({"kind":"role","username":username,"role":role})
        }
        "people.cancel.request" => json!({"kind":"cancel","username":username}),
        "people.remove.request" => json!({"kind":"remove","username":username}),
        _ => return Err(ActionFailure::new(Exit::Usage, "Choose a People command.")),
    };
    Ok(value)
}

/// Load public grant scope metadata, or select the one grant or node to change.
#[cfg(feature = "plugin-secrets")]
fn proxy_input(action: &str, matches: &ArgMatches) -> Result<Value, ActionFailure> {
    use std::io::Read as _;
    let invalid = || {
        ActionFailure::new(
            Exit::Usage,
            "Provide a valid proxy scope, grant, or mesh node ID.",
        )
    };
    if action == "secrets.proxy.grant.request" {
        let path = matches
            .get_one::<String>("scope_file")
            .ok_or_else(invalid)?;
        let mut scope_json = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(16 * 1024 + 1).read_to_end(&mut scope_json))
            .map_err(|_| invalid())?;
        if scope_json.len() > 16 * 1024 {
            return Err(invalid());
        }
        let mut scope: infraternal_plugin_secrets::proxy_policy::GrantScope =
            serde_json::from_slice(&scope_json).map_err(|_| invalid())?;
        scope.account.node_name.clear();
        return serde_json::to_value(scope).map_err(|_| invalid());
    }
    if action == "secrets.proxy.grant.revoke" {
        let id = matches.get_one::<String>("grant").ok_or_else(invalid)?;
        let id = uuid::Uuid::parse_str(id).map_err(|_| invalid())?;
        return Ok(json!({"id": id}));
    }
    let node = matches
        .get_one::<String>("node")
        .and_then(|node| node.parse::<u64>().ok())
        .filter(|node| *node > 0 && i64::try_from(*node).is_ok())
        .ok_or_else(invalid)?;
    Ok(json!({"node": node, "assigned": action == "secrets.proxy.mark"}))
}

/// Send hosted actions through their existing review or progress adapter.
async fn dispatch(
    action: infraternal_plugin_api::ActionDef,
    server: &Url,
    api_key: &str,
    input: Value,
    json_output: bool,
) -> Result<Value, ActionFailure> {
    match action.id {
        #[cfg(feature = "ssh")]
        "ssh.start" => client_host_setup::run(server, api_key, &input, json_output).await,
        "remote.host.list" => list_hosts(server, api_key, input).await,
        "remote.host.remove" | "remote.host.forget" => {
            let input = resolve_host_name(server, api_key, input).await?;
            review_change(server, api_key, action.id, input, json_output).await
        }
        "keys.revoke" => review_change(server, api_key, action.id, input, json_output).await,
        "people.invite.request"
        | "people.role.request"
        | "people.cancel.request"
        | "people.remove.request" => approve_people_command(server, api_key, input).await,
        #[cfg(feature = "plugin-secrets")]
        "secrets.proxy.grant.request" => {
            poll_app_approval(server, api_key, &input, &PROXY_APPROVAL).await
        }
        #[cfg(feature = "plugin-secrets")]
        "secrets.proxy.grant.revoke" => {
            let receipt = post_json(server, api_key, "/auth/proxy-grant-revoke", &input).await?;
            if receipt["revoked"] == true && receipt["applied"] != true {
                return Err(ActionFailure::new(
                    Exit::Unreachable,
                    "Revocation is saved. The proxy has not acknowledged it.",
                ));
            }
            Ok(receipt)
        }
        #[cfg(feature = "plugin-secrets")]
        "secrets.proxy.mark" | "secrets.proxy.unmark" => {
            let receipt = post_json(server, api_key, "/auth/proxy-set-role", &input).await?;
            if action.id == "secrets.proxy.unmark" && receipt["applied"] != true {
                return Err(ActionFailure::new(
                    Exit::Unreachable,
                    "Role removal is saved. The proxy has not acknowledged it.",
                ));
            }
            Ok(receipt)
        }
        "security.admin-window.read" => {
            post_json(server, api_key, "/auth/admin-window-cli-read", &input).await
        }
        "security.admin-window.update" => {
            let event = post_json(server, api_key, "/auth/admin-window-cli-update", &input).await?;
            if event["action_id"] != infraternal_plugin_api::ADMIN_WINDOW_UPDATE.id
                || print_action_approval(server, "action-approval", &event).is_none()
            {
                return Err(ActionFailure::new(
                    Exit::Failed,
                    "The server returned an invalid approval link.",
                ));
            }
            wait_for_action_receipt(
                server,
                api_key,
                &event,
                "/auth/admin-window-cli-result",
                "Admin window approval ended.",
            )
            .await
        }
        _ => post_action(server, api_key, action.id, &input).await,
    }
}

/// Whether `raw` can be a host name: what `hosts list` shows in its Name column.
/// Anything else (spaces, slashes, escape characters) is refused before any lookup.
fn is_host_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 253
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// Turn `{"host_name": …}` into the `{"host_id": …}` the server's removal takes, by reading
/// the host list. Input that already names an ID passes through unchanged.
async fn resolve_host_name(
    server: &Url,
    api_key: &str,
    mut input: Value,
) -> Result<Value, ActionFailure> {
    let Some(name) = input
        .as_object_mut()
        .and_then(|input| input.remove("host_name"))
    else {
        return Ok(input);
    };
    let name = name.as_str().unwrap_or_default().to_owned();
    let list = list_hosts(server, api_key, json!({"after": null})).await?;
    input["host_id"] = json!(host_id_by_name(&list, &name)?);
    Ok(input)
}

/// Find the one host called `name` in a `hosts list` reply. Names compare without case, as
/// host names do. No match is not-found; several matches refuse and list their IDs, so the
/// person picks one instead of the CLI guessing. The name itself is never echoed (D299).
fn host_id_by_name(list: &Value, name: &str) -> Result<String, ActionFailure> {
    let matches: Vec<&str> = list["hosts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|host| {
            host["name"]
                .as_str()
                .is_some_and(|host_name| host_name.eq_ignore_ascii_case(name))
        })
        .filter_map(|host| host["id"].as_str())
        .collect();
    match matches.as_slice() {
        [id] => Ok((*id).to_owned()),
        [] => {
            let mut failure =
                ActionFailure::new(Exit::NotFound, "No host on this server has that name.");
            failure.next = Some("infraternal hosts list".to_owned());
            Err(failure)
        }
        ids => {
            let ids: Vec<String> = ids.iter().map(|id| terminal_safe(id)).collect();
            Err(ActionFailure::new(
                Exit::Usage,
                format!(
                    "{} hosts have that name. Run the command again with one of their IDs.",
                    ids.len()
                ),
            )
            .with_details(ids.join("\n"), json!({"host_ids": ids})))
        }
    }
}

/// Paths and fragment type for a CLI request that the app approves.
struct AppApproval {
    /// Starts the draft at the signed-in origin.
    start: &'static str,
    /// Polls the receipt at that same origin.
    result: &'static str,
    /// Whether the receipt route waits for a change before replying.
    wait_for_change: bool,
    /// App review route carried only in the local fragment.
    fragment: &'static str,
}

/// People commands use their existing passkey approval route.
const PEOPLE_APPROVAL: AppApproval = AppApproval {
    start: "/auth/people-command-start",
    result: "/auth/people-command-result",
    wait_for_change: true,
    fragment: "people-request",
};

/// URL fragment for opening the credential proxy approval in the app.
const PROXY_GRANT_FRAGMENT: &str = "proxy-grant";

/// Credential proxy grants use the same browser handoff as People changes.
#[cfg(feature = "plugin-secrets")]
const PROXY_APPROVAL: AppApproval = AppApproval {
    start: "/auth/proxy-grant-start",
    result: "/auth/proxy-grant-result",
    wait_for_change: false,
    fragment: PROXY_GRANT_FRAGMENT,
};

/// Convert the shared passkey receipt to the People command's output format.
async fn approve_people_command(
    server: &Url,
    api_key: &str,
    input: Value,
) -> Result<Value, ActionFailure> {
    let receipt = poll_app_approval(server, api_key, &input, &PEOPLE_APPROVAL).await?;
    if let Some(value) = receipt.get("value") {
        return people_receipt(server, &input, value.clone());
    }
    if input["kind"] == "invite" {
        return Err(ActionFailure::new(
            Exit::Failed,
            "The invite was created. Read People to recover or replace its link.",
        ));
    }
    Ok(receipt)
}

/// Show the exact server's approval link and poll with the same scoped key.
async fn poll_app_approval(
    server: &Url,
    api_key: &str,
    input: &Value,
    flow: &AppApproval,
) -> Result<Value, ActionFailure> {
    let start = post_json(server, api_key, flow.start, input).await?;
    let invalid = || {
        ActionFailure::new(
            Exit::Failed,
            "The server returned an invalid approval request.",
        )
    };
    let request_field = if flow.wait_for_change {
        "request_id"
    } else {
        "request"
    };
    let request = start[request_field]
        .as_str()
        .filter(|text| {
            text.len() == 43
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .ok_or_else(invalid)?;
    let request = Zeroizing::new(request.to_owned());
    if flow.wait_for_change {
        print_action_approval(server, flow.fragment, &start).ok_or_else(invalid)?;
    } else {
        let mut link = server.clone();
        link.set_fragment(Some(&format!("{}={}", flow.fragment, request.as_str())));
        eprintln!("Open this link and confirm with your passkey:\n{link}");
    }
    let poll = if flow.wait_for_change {
        json!({"token":request.as_str(),"wait":true})
    } else {
        json!({"token":request.as_str()})
    };
    let end = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let reply = post_json(server, api_key, flow.result, &poll).await?;
        let state = reply["state"].as_str();
        match state {
            Some("pending") => {}
            Some("pending_activation") if flow.fragment == PROXY_GRANT_FRAGMENT => {}
            Some("done") => return Ok(reply),
            Some("ask_again" | "expired") => {
                return Err(ActionFailure::new(
                    Exit::NotAllowed,
                    "The approval is no longer available. Ask again.",
                ));
            }
            Some("refused") => {
                let message = reply["message"].as_str().map_or_else(
                    || "The server refused the change.".to_owned(),
                    terminal_safe,
                );
                return Err(ActionFailure::new(Exit::NotAllowed, message));
            }
            _ => return Err(invalid()),
        }
        if tokio::time::Instant::now() >= end {
            return Err(ActionFailure::new(
                Exit::Failed,
                if state == Some("pending_activation") {
                    "The app saved the grant. The proxy has not activated it."
                } else {
                    "Passkey approval timed out. Run the command again."
                },
            ));
        }
        if !flow.wait_for_change {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }
}

/// Show a link, short code and terminal QR using the saved server origin.
pub(crate) fn print_action_approval(server: &Url, fragment: &str, reply: &Value) -> Option<()> {
    let request = reply["request_id"]
        .as_str()
        .or_else(|| reply["request"].as_str())?;
    if !infraternal_sign_in::server_capability_has_shape(request, 43) {
        return None;
    }
    let code = reply["user_code"].as_str()?;
    if request.get(..8) != Some(code) {
        return None;
    }
    let mut link = server.clone();
    link.set_fragment(Some(&format!("{fragment}={request}")));
    if reply["approval_url"].as_str() != Some(link.as_str()) {
        return None;
    }
    eprintln!(
        "Approval needed. Open this link and confirm with your passkey:\n{link}\nCode {code}"
    );
    if std::io::IsTerminal::is_terminal(&std::io::stderr())
        && let Some(qr) = sign_in::terminal_qr(link.as_str())
    {
        eprintln!("{qr}");
    }
    Some(())
}

/// Only print a server-local HTTPS invite with the expected fragment shape.
fn people_receipt(server: &Url, input: &Value, mut receipt: Value) -> Result<Value, ActionFailure> {
    if input["kind"] != "invite" {
        return Ok(receipt);
    }
    let valid = receipt["link"]
        .as_str()
        .and_then(|link| Url::parse(link).ok())
        .is_some_and(|link| {
            link.origin() == server.origin()
                && link.path() == "/"
                && link.query().is_none()
                && link.username().is_empty()
                && link.password().is_none()
                && link
                    .fragment()
                    .and_then(|fragment| fragment.strip_prefix("invite="))
                    .is_some_and(|secret| {
                        secret.len() == 43
                            && secret
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    })
        });
    if !valid {
        return Err(ActionFailure::new(
            Exit::Failed,
            "The server returned an invalid invite link.",
        ));
    }
    if let Some(fields) = receipt.as_object_mut() {
        fields.remove("qr");
    }
    Ok(receipt)
}

async fn post_action(
    server: &Url,
    api_key: &str,
    action_id: &str,
    input: &Value,
) -> Result<Value, ActionFailure> {
    let path = format!("/v1/actions/{action_id}");
    post_json(server, api_key, &path, input).await
}

/// D28: show the named dry run before the person (or `--yes`) confirms.
/// The mutation repeats the reviewed input with its single-use token, which is never printed.
/// `--dry-run` stops after the review and changes nothing.
async fn review_change(
    server: &Url,
    api_key: &str,
    action_id: &str,
    mut input: Value,
    json_output: bool,
) -> Result<Value, ActionFailure> {
    let yes = input
        .as_object_mut()
        .and_then(|fields| fields.remove("yes"))
        .and_then(|yes| yes.as_bool())
        .unwrap_or(false);
    let review_only = input["dry_run"] == true;
    input["dry_run"] = true.into();
    let mut review = post_action(server, api_key, action_id, &input).await?;
    let token = take_review_token(&mut review);
    let review = scrub_value(review, api_key);
    if action_id == "keys.revoke" {
        if review["id"] != input["id"]
            || !review["device"].is_string()
            || !review["revocable"].is_boolean()
        {
            return Err(ActionFailure::new(
                Exit::Failed,
                "The server returned an invalid key review.",
            ));
        }
        if !review_only && review["revocable"] == false {
            return Ok(json!({"id": review["id"], "device": review["device"], "revoked": false}));
        }
    }
    if review_only {
        return Ok(review);
    }
    let token = token.ok_or_else(|| {
        ActionFailure::new(
            Exit::Failed,
            "The server did not return a review for this action, so nothing changed.",
        )
    })?;
    if !confirm_removal(&review, yes, json_output) {
        return Err(ActionFailure::new(
            Exit::NotAllowed,
            if action_id == "keys.revoke" {
                "Nothing changed. Confirm in a terminal, or review with `--dry-run` and pass `--yes`."
            } else {
                "Nothing changed. Confirm in a terminal, or check the dry run with `--dry-run` and pass `--yes`."
            },
        )
        .with_details(
            "The action needs a confirmation after its dry run.",
            review,
        ));
    }
    let result = post_action(
        server,
        api_key,
        action_id,
        &confirmed_removal(input, token.as_str()),
    )
    .await?;
    if result["code"] != "approval_needed" {
        return Ok(result);
    }
    if result["action_id"] != action_id {
        return Err(ActionFailure::new(
            Exit::Failed,
            "The server asked for approval of a different action.",
        ));
    }
    print_action_approval(server, "action-approval", &result).ok_or_else(|| {
        ActionFailure::new(
            Exit::Failed,
            "The server returned an invalid approval link.",
        )
    })?;
    wait_for_action_receipt(
        server,
        api_key,
        &result,
        "/auth/action-approval-result",
        "Host removal approval ended.",
    )
    .await
}

/// Wait on the server's change notices using the same key that asked for approval.
async fn wait_for_action_receipt(
    server: &Url,
    api_key: &str,
    event: &Value,
    path: &str,
    ended: &'static str,
) -> Result<Value, ActionFailure> {
    let request = event["request_id"].as_str().ok_or_else(|| {
        ActionFailure::new(
            Exit::Failed,
            "The server returned an invalid approval request.",
        )
    })?;
    let end = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let receipt =
            post_json(server, api_key, path, &json!({"token":request,"wait":true})).await?;
        match receipt["state"].as_str() {
            Some("done") => return Ok(receipt.get("value").cloned().unwrap_or(receipt)),
            Some("pending") if tokio::time::Instant::now() < end => {}
            _ => {
                return Err(ActionFailure::new(Exit::NotAllowed, ended));
            }
        }
    }
}

/// Take the review token out of a dry run's result so that it is never printed.
fn take_review_token(review: &mut Value) -> Option<Zeroizing<String>> {
    let fields = review.as_object_mut()?;
    fields.remove("review_expires_in");
    match fields.remove("review_token")? {
        Value::String(token) if !token.is_empty() => Some(Zeroizing::new(token)),
        _ => None,
    }
}

/// The real call repeats the reviewed input exactly, as the token is bound to it.
fn confirmed_removal(mut input: Value, token: &str) -> Value {
    input["dry_run"] = false.into();
    input["review_token"] = token.into();
    input
}

/// Show the dry run on stderr and ask. Only a terminal can answer; `--json` and pipes need
/// `--yes`. The action label and effect come from the server and are made terminal-safe.
fn confirm_removal(review: &Value, yes: bool, json_output: bool) -> bool {
    use std::io::{BufRead, IsTerminal, Read, Write};
    let label = terminal_safe(review["label"].as_str().unwrap_or("Change this host"));
    if !json_output {
        eprintln!("Dry run: {label}");
        if let Some(effect) = review["effect"].as_str() {
            eprintln!("{}", terminal_safe(effect));
        }
    }
    if yes {
        return true;
    }
    if json_output || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return false;
    }
    eprint!("{label}? Type yes to confirm: ");
    if std::io::stderr().flush().is_err() {
        return false;
    }
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .take(128)
        .read_line(&mut answer)
        .is_ok()
        && answer.trim() == "yes"
}

/// Seconds since the Unix epoch, for turning the server's timestamps into "3 h ago".
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The `hosts list` headline: how many hosts there are and how many are online now.
fn host_list_message(data: &Value) -> String {
    let hosts = data["hosts"].as_array().map_or(&[][..], Vec::as_slice);
    match hosts.len() {
        0 => "No hosts yet. Add one with `infraternal up` on the machine, or `infraternal hosts add`."
            .to_owned(),
        count => {
            let online = hosts.iter().filter(|host| host["online"] == true).count();
            let noun = if count == 1 { "host" } else { "hosts" };
            format!("{count} {noun}, {online} online.")
        }
    }
}

/// One host's state in words: online, offline with when it was last seen, or its pending cleanup.
fn host_state(host: &Value, now: u64) -> String {
    if let Some(cleanup) = host["state"].as_str() {
        return format!("removed, {}", terminal_safe(&cleanup.replace('_', " ")));
    }
    if host["online"] == true {
        return "online".to_owned();
    }
    match host["last_seen"].as_u64() {
        Some(seen) => format!(
            "offline, seen {}",
            infraternal_plugin_api::present::age(now.saturating_sub(seen))
        ),
        None => "offline".to_owned(),
    }
}

/// The `hosts list` table: what a person recognises a host by first, its ID last so it stays copyable.
/// JSON keeps every field, including the raw timestamps.
fn host_list_body(data: &Value, now: u64, options: RenderOptions) -> String {
    let Some(hosts) = data["hosts"].as_array().filter(|hosts| !hosts.is_empty()) else {
        return String::new();
    };
    let text = |value: &Value| terminal_safe(value.as_str().unwrap_or_default());
    let rows: Vec<Vec<String>> = hosts
        .iter()
        .map(|host| {
            let kind = if host["device"] == true {
                "device".to_owned()
            } else {
                text(&host["mode"])
                    .replace("rootful", "root")
                    .replace("rootless", "user")
            };
            vec![
                text(&host["name"]),
                text(&host["user"]),
                text(&host["os"]),
                host_state(host, now),
                kind,
                text(&host["id"]),
            ]
        })
        .collect();
    infraternal_plugin_api::present::styled_terminal_table(
        &["Name", "User", "System", "State", "Install", "ID"],
        &rows,
        0,
        options.usable_width().max(47),
        options.terminal,
        options.color,
    )
}

/// The `people` headline: how many people, open invites and places there are.
fn people_message(data: &Value) -> String {
    let people = data["people"].as_array().map_or(0, Vec::len);
    let invites = data["invites"].as_array().map_or(0, Vec::len);
    let noun = if people == 1 { "person" } else { "people" };
    let mut message = format!("{people} {noun}");
    if invites > 0 {
        let invite_noun = if invites == 1 {
            "open invite"
        } else {
            "open invites"
        };
        let _ = write!(message, ", {invites} {invite_noun}");
    }
    if let Some(max) = data["max"].as_u64() {
        let _ = write!(message, " ({max} places)");
    }
    message.push('.');
    message
}

/// The `people` table: username, name and one role word, then open invites with their expiry.
/// Account IDs stay in JSON; people know each other by username.
fn people_body(data: &Value, now: u64, options: RenderOptions) -> String {
    let text = |value: &Value| terminal_safe(value.as_str().unwrap_or_default());
    let width = options.usable_width().max(47);
    let mut rows: Vec<Vec<String>> = data["people"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|person| {
            let mut role = if person["owner"] == true {
                "Owner"
            } else if person["admin"] == true {
                "Admin"
            } else {
                "Member"
            }
            .to_owned();
            if person["id"] == data["caller"] {
                role.push_str(" (you)");
            }
            if person["ca_pending"] == true {
                role.push_str(", CA key copy pending");
            }
            vec![
                text(&person["username"]),
                text(&person["display_name"]),
                role,
            ]
        })
        .collect();
    rows.extend(
        data["invites"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|invite| {
                let role = if invite["admin"] == true {
                    "Admin"
                } else {
                    "Member"
                };
                vec![
                    text(&invite["username"]),
                    invite_state(invite["expires"].as_u64().unwrap_or(0), now),
                    role.to_owned(),
                ]
            }),
    );
    if rows.is_empty() {
        return String::new();
    }
    infraternal_plugin_api::present::styled_terminal_table(
        &["Username", "Name", "Role"],
        &rows,
        0,
        width,
        options.terminal,
        options.color,
    )
}

/// An open invite's state in words: when it expires, or that it already has. An invite
/// whose time is up says "expired", never "expires in 0 min" (#794).
fn invite_state(expires: u64, now: u64) -> String {
    let left = expires.saturating_sub(now);
    if left < 60 {
        return "invite expired".to_owned();
    }
    let expires = if left >= 86_400 {
        format!("{} d", left / 86_400)
    } else if left >= 3_600 {
        format!("{} h", left / 3_600)
    } else {
        format!("{} min", left / 60)
    };
    format!("invited, expires in {expires}")
}

/// The admin window as an answer: how long a browser keeps admin rights after a passkey.
fn admin_window_message(data: &Value, id: &str) -> String {
    let Some(minutes) = data["admin_window_minutes"].as_u64() else {
        return success_message(id).to_owned();
    };
    let length = if minutes % 60 == 0 {
        let hours = minutes / 60;
        format!("{hours} {}", if hours == 1 { "hour" } else { "hours" })
    } else {
        format!("{minutes} minutes")
    };
    let verb = if id == "security.admin-window.update" {
        "now keeps"
    } else {
        "keeps"
    };
    format!("A browser {verb} admin rights for {length} after a passkey sign-in.")
}

/// Render the inventory with the shared terminal table while keeping absolute timestamps in JSON.
/// The final column preserves whole IDs even when the table falls back to labeled rows.
fn key_list_body(data: &Value, options: RenderOptions) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let Some(keys) = data["keys"].as_array().filter(|keys| !keys.is_empty()) else {
        return String::new();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let rows: Vec<Vec<String>> = keys
        .iter()
        .map(|key| {
            let scopes = key["scopes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(terminal_safe)
                .collect::<Vec<_>>()
                .join(", ");
            let ttl = key["expires_at"].as_u64().unwrap_or(0).saturating_sub(now);
            let expiry = if ttl >= 86_400 {
                format!("{}d {}h", ttl / 86_400, ttl % 86_400 / 3_600)
            } else if ttl >= 3_600 {
                format!("{}h {}m", ttl / 3_600, ttl % 3_600 / 60)
            } else {
                format!("{}m {}s", ttl / 60, ttl % 60)
            };
            vec![
                terminal_safe(key["device"].as_str().unwrap_or_default()),
                scopes,
                expiry,
                terminal_safe(key["id"].as_str().unwrap_or_default()),
            ]
        })
        .collect();
    infraternal_plugin_api::present::styled_terminal_table(
        &["Name", "Scopes", "Expires in", "ID"],
        &rows,
        0,
        options.usable_width().max(47),
        options.terminal,
        options.color,
    )
}

async fn list_hosts(server: &Url, api_key: &str, input: Value) -> Result<Value, ActionFailure> {
    let mut after = input
        .get("after")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut seen = HashSet::new();
    let mut hosts = Vec::new();
    for _ in 0..MAX_HOST_PAGES {
        let page =
            post_action(server, api_key, "remote.host.list", &json!({"after":after})).await?;
        let page_hosts = page["hosts"].as_array().ok_or_else(|| {
            ActionFailure::new(Exit::Failed, "The server returned an invalid host list.")
        })?;
        hosts.extend(page_hosts.iter().cloned());
        match page.get("next") {
            Some(Value::Null) => return Ok(json!({"hosts":hosts,"next":null})),
            Some(Value::String(cursor)) if !cursor.is_empty() && seen.insert(cursor.clone()) => {
                after = Some(cursor.clone());
            }
            _ => {
                return Err(ActionFailure::new(
                    Exit::Failed,
                    "The server returned an invalid host-list cursor.",
                ));
            }
        }
    }
    let cursor = after.unwrap_or_default();
    Err(ActionFailure::new(
        Exit::Partial,
        "The host list reached its bounded page limit before it was complete.",
    )
    .with_details(
        format!("Continue with `infraternal hosts list --after {cursor}`."),
        json!({"hosts":hosts,"next":cursor}),
    ))
}

/// Convert a scoped host setup failure into the shared CLI envelope.
#[cfg(any(feature = "ssh", test))]
fn host_setup_failure(event: Value) -> ActionFailure {
    let failure = &event["failure"];
    let reason = failure["message"]
        .as_str()
        .or_else(|| event["message"].as_str())
        .unwrap_or("The remote host setup failed.");
    let mut details = terminal_safe(reason);
    if let Some(stderr) = failure["captured_stderr"]
        .as_str()
        .filter(|text| !text.is_empty())
    {
        details.push_str("\n\nCaptured remote setup stderr:\n");
        details.push_str(&terminal_safe(stderr));
    }
    let exit = match failure["kind"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "unreachable" => Exit::Unreachable,
        _ => Exit::Failed,
    };
    ActionFailure::new(exit, "Host setup failed.").with_details(details, event)
}

/// Present the bootstrap route’s refusal without choosing the required proof.
#[cfg(any(feature = "ssh", test))]
fn bootstrap_event_failure(event: Value) -> ActionFailure {
    let (exit, message) = match event["error"].as_str().unwrap_or_default() {
        "rate_limited" => (
            Exit::NotAllowed,
            "The server rate limit blocked this host setup action. Wait a minute before retrying.",
        ),
        "unauthorized" => (
            Exit::NotAllowed,
            "The saved server key is no longer authorized. Sign in again with hosts:write.",
        ),
        _ => (Exit::Failed, "The server refused the host setup request."),
    };
    let details = event["error"].as_str().map_or_default(terminal_safe);
    ActionFailure::new(exit, message).with_details(details, event)
}

async fn post_json(
    server: &Url,
    api_key: &str,
    path: &str,
    body: &Value,
) -> Result<Value, ActionFailure> {
    tokio::time::timeout(HTTP_TIMEOUT, post_json_inner(server, api_key, path, body))
        .await
        .map_err(|_| ActionFailure::new(Exit::Unreachable, "The server request timed out."))?
}

/// Send one authenticated action request over TLS and translate its response into a CLI result.
async fn post_json_inner(
    server: &Url,
    api_key: &str,
    path: &str,
    body: &Value,
) -> Result<Value, ActionFailure> {
    let (status, bytes) = exchange(server, api_key, path, body, Surface::Cli)
        .await
        .map_err(|failure| match failure {
            Exchange::Connect => ActionFailure::new(
                Exit::Unreachable,
                "The server could not be reached securely.",
            ),
            Exchange::Start => ActionFailure::new(
                Exit::Unreachable,
                "The secure server request could not start.",
            ),
            Exchange::Prepare(message) => ActionFailure::new(Exit::Failed, message),
            Exchange::NoAnswer => ActionFailure::new(
                Exit::Unreachable,
                "The server did not answer the action request.",
            ),
            Exchange::Oversized => ActionFailure::new(
                Exit::Failed,
                "The server returned an oversized action result.",
            ),
        })?;
    if status == StatusCode::BAD_REQUEST {
        return Err(if path == "/auth/people-command-start" {
            people_request_failure(&bytes)
        } else {
            bad_request_failure(&bytes)
        });
    }
    if status == StatusCode::PRECONDITION_REQUIRED
        && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
        && is_challenge(&value)
    {
        let value = scrub_value(value, api_key);
        return if value["code"] == "approval_needed" && value["approval_url"].is_string() {
            Ok(value)
        } else {
            Err(challenge_failure(value))
        };
    }
    if !status.is_success() {
        return Err(action_status_failure(path, status));
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        ActionFailure::new(
            Exit::Failed,
            "The server returned an invalid action result.",
        )
    })
}

/// After a command: when a reply from `server` said the server moved, and the notice checked out
/// with this key, confirm the new address and save it in place of the old one (D478). Says so
/// on stderr in one line, so JSON on stdout stays clean. Any failure changes nothing: the old
/// address keeps working during the move, and the next command tries again.
async fn follow_move(server: &Url, api_key: &str) {
    let old = server.origin().ascii_serialization();
    let Some(moved) = super::server_move::take(&old) else {
        return;
    };
    let Ok(new) = Url::parse(&moved.new) else {
        return;
    };
    let confirmed = tokio::time::timeout(
        HTTP_TIMEOUT,
        exchange(&new, api_key, "/v1/move/confirm", &json!({}), Surface::Cli),
    )
    .await;
    let Ok(Ok((status, bytes))) = confirmed else {
        eprintln!(
            "This server is moving to {}. It does not answer there yet; this machine keeps using {old}.",
            terminal_safe(&moved.new)
        );
        return;
    };
    let answered = serde_json::from_slice::<Value>(&bytes).ok();
    if !status.is_success()
        || answered.as_ref().and_then(|value| value["origin"].as_str()) != Some(moved.new.as_str())
    {
        return;
    }
    match sign_in::replace_saved_server(&old, &moved.new) {
        Ok(_) => eprintln!(
            "This server moved to {}. Saved the new address.",
            terminal_safe(&moved.new)
        ),
        Err(_) => eprintln!(
            "This server moved to {}. The new address could not be saved; run `infraternal sign-in {}`.",
            terminal_safe(&moved.new),
            terminal_safe(&moved.new)
        ),
    }
}

/// A typed challenge is a route result. Error text alone never requests another sign-in.
fn is_challenge(value: &Value) -> bool {
    value["type"] == "challenge"
        && value["action_id"].is_string()
        && matches!(
            value["code"].as_str(),
            Some("proof_required" | "approval_needed")
        )
        && matches!(
            value["challenge"]["kind"].as_str(),
            Some("passkey" | "oidc")
        )
}

/// Present a route challenge. Keep its fields for JSON output and show issued delivery in text.
fn challenge_failure(event: Value) -> ActionFailure {
    ActionFailure::new(Exit::NotAllowed, "Approval needed.")
        .with_details(challenge_details(&event), event)
}

/// Render the issued URL and code for the person running the command.
pub(crate) fn challenge_details(event: &Value) -> String {
    if let (Some(url), Some(code)) = (event["approval_url"].as_str(), event["user_code"].as_str()) {
        format!(
            "Open {} and match code {}.",
            terminal_safe(url),
            terminal_safe(code)
        )
    } else {
        "The server asked for approval before it can run this action.".to_owned()
    }
}

/// How one request can fail before there is an answer to read.
enum Exchange {
    /// No secure connection: nothing was sent.
    Connect,
    /// The HTTP session did not start: nothing was sent.
    Start,
    /// The request could not be built; the sentence says why.
    Prepare(&'static str),
    /// The request was sent and no answer came: its effect is unknown.
    NoAnswer,
    /// The answer was larger than the CLI reads.
    Oversized,
}

/// Post one action to `server` with the key, naming the client `surface` for the server's audit,
/// and read the status and the bounded body.
async fn exchange(
    server: &Url,
    api_key: &str,
    path: &str,
    body: &Value,
    surface: Surface,
) -> Result<(StatusCode, bytes::Bytes), Exchange> {
    let stream = tls_stream(server).await.map_err(|()| Exchange::Connect)?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|_| Exchange::Start)?;
    let task = Connection(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let body = serde_json::to_vec(body)
        .map_err(|_| Exchange::Prepare("The action input could not be encoded."))?;
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(HOST, host_header(server))
        .header(
            AUTHORIZATION,
            bearer_header(api_key)
                .map_err(|()| Exchange::Prepare("The saved server key is invalid."))?,
        )
        .header(CONTENT_TYPE, "application/json")
        .header(SURFACE_HEADER, surface.label())
        .body(Full::new(bytes::Bytes::from(body)))
        .map_err(|_| Exchange::Prepare("The server request could not be prepared."))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| Exchange::NoAnswer)?;
    let status = response.status();
    // A server that moved says so on every reply that reached its old address (D478).
    super::server_move::note(
        &server.origin().ascii_serialization(),
        api_key,
        response.headers(),
    );
    let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
        .collect()
        .await
        .map_err(|_| Exchange::Oversized)?
        .to_bytes();
    drop(task);
    Ok((status, bytes))
}

/// A signed-in server for the commands and the MCP server that run governed actions with this
/// machine's saved key (#686). The key never leaves this struct except in the request header,
/// and every answer is scrubbed of it and made safe for a terminal before it is returned.
#[cfg(feature = "release")]
pub(crate) struct Remote {
    /// The server's origin.
    server: Url,
    /// The saved API key.
    api_key: Zeroizing<String>,
    /// The scopes the key was approved with.
    scopes: Vec<String>,
    /// How the server's audit names this client.
    surface: Surface,
}

/// Why a remote governed call has no result.
#[cfg(feature = "release")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RemoteFailure {
    /// Nothing reached the server.
    NotSent,
    /// The request was sent and no usable answer came: it may have run.
    NoAnswer,
    /// The server refused, with its status and its own sentence when it sent one.
    Refused(StatusCode, Option<String>),
    /// The route asked the caller to complete this proof.
    Challenge(Value),
    /// The answer could not be read.
    Unreadable,
}

#[cfg(feature = "release")]
impl Remote {
    /// Read the key saved for `server` (or the only one saved) from the private credential store.
    ///
    /// # Errors
    /// The sentence and exit code saying how to sign in or choose a server.
    pub(crate) fn signed_in(
        server: Option<&str>,
        surface: Surface,
    ) -> Result<Self, (String, Exit)> {
        // This caller keeps only a sentence, so the sign-in step goes into it.
        let refusal = |failure: ActionFailure| match failure.next {
            Some(next) => (format!("{} Run `{next}`.", failure.message), failure.exit),
            None => (failure.message, failure.exit),
        };
        let credential = sign_in::load_api_credential(server)
            .map_err(|error| refusal(credential_failure(error, named_server(server).as_deref())))?;
        let server = Url::parse(&credential.server).map_err(|_| {
            (
                "The saved server address is invalid. Run sign-in again with an HTTPS origin."
                    .to_owned(),
                Exit::Usage,
            )
        })?;
        Ok(Self {
            server,
            api_key: credential.api_key,
            scopes: credential.scopes,
            surface,
        })
    }

    /// The server's origin, for next steps.
    pub(crate) fn server(&self) -> String {
        self.server.origin().ascii_serialization()
    }

    /// Say how to get `scope` when the saved key was not approved with it.
    ///
    /// # Errors
    /// The sentence naming the missing scope and the sign-in command.
    pub(crate) fn require_scope(&self, scope: &str) -> Result<(), String> {
        if self.scopes.iter().any(|granted| granted == scope) {
            return Ok(());
        }
        Err(format!(
            "This device key does not include {scope}. Run `infraternal sign-in {} --scope {scope}` and approve with your passkey.",
            self.server()
        ))
    }

    /// Run one governed action and return its result.
    ///
    /// # Errors
    /// See [`RemoteFailure`].
    pub(crate) async fn call(
        &self,
        action_id: &str,
        input: &Value,
    ) -> Result<Value, RemoteFailure> {
        let mut body = input.clone();
        let path = if let Some((kind, _)) = infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS
            .iter()
            .find(|(_, action)| action.id == action_id)
        {
            let fields = body.as_object_mut().ok_or(RemoteFailure::NotSent)?;
            if fields.insert("kind".to_owned(), json!(kind)).is_some() {
                return Err(RemoteFailure::NotSent);
            }
            "/auth/people-command-start".to_owned()
        } else if action_id == infraternal_plugin_api::PEOPLE_APPROVAL_RESULT.id {
            "/auth/people-command-result".to_owned()
        } else if action_id == infraternal_plugin_api::HOST_APPROVAL_RESULT.id {
            "/auth/action-approval-result".to_owned()
        } else {
            format!("/v1/actions/{action_id}")
        };
        self.post(&path, &body).await
    }

    /// Post `body` to the server route `path` with the saved key, as [`Self::call`] does for
    /// a governed action. For the routes that are not actions, such as the steps of
    /// `infraternal agent move-to-system` (#795).
    ///
    /// # Errors
    /// See [`RemoteFailure`].
    pub(crate) async fn post(&self, path: &str, body: &Value) -> Result<Value, RemoteFailure> {
        let (status, bytes) = tokio::time::timeout(
            GOVERNED_TIMEOUT,
            exchange(&self.server, &self.api_key, path, body, self.surface),
        )
        .await
        .map_err(|_| RemoteFailure::NoAnswer)?
        .map_err(|failure| match failure {
            Exchange::Connect | Exchange::Start | Exchange::Prepare(_) => RemoteFailure::NotSent,
            Exchange::NoAnswer => RemoteFailure::NoAnswer,
            Exchange::Oversized => RemoteFailure::Unreadable,
        })?;
        let value = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .map(|value| scrub_value(value, &self.api_key));
        match (status.is_success(), value) {
            (true, Some(value)) => Ok(value),
            (true, None) => Err(RemoteFailure::Unreadable),
            (false, Some(value))
                if status == StatusCode::PRECONDITION_REQUIRED && is_challenge(&value) =>
            {
                Err(RemoteFailure::Challenge(value))
            }
            (false, value) => Err(RemoteFailure::Refused(
                status,
                value.and_then(|value| value["error"].as_str().map(str::to_owned)),
            )),
        }
    }
}

/// Explain invalid People input using only fixed codes from the request route.
fn people_request_failure(body: &[u8]) -> ActionFailure {
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return status_failure(StatusCode::BAD_REQUEST);
    };
    let (exit, message) = match body["code"].as_str() {
        Some("people_person_not_found") => (
            Exit::NotFound,
            "No person has that username. Check the name in `infraternal people list`.",
        ),
        Some("people_invite_not_found") => (
            Exit::NotFound,
            "No open invite has that username. Check the name in `infraternal people list`.",
        ),
        Some("people_owner_protected") => (
            Exit::NotAllowed,
            "You cannot change the owner's role or remove the owner.",
        ),
        Some("people_username_invalid") => (
            Exit::Failed,
            "That username is invalid or reserved by the system. Choose another username.",
        ),
        _ => return status_failure(StatusCode::BAD_REQUEST),
    };
    ActionFailure::new(exit, message)
}

/// A 400 names a refused review (D28) by a fixed code; any other 400 stays generic.
fn bad_request_failure(body: &[u8]) -> ActionFailure {
    let code = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|body| body["error"].as_str().map(str::to_owned));
    match code.as_deref() {
        Some("review_required" | "review_invalid") => ActionFailure::new(
            Exit::Failed,
            "The removal review expired or was already used, so nothing was removed. Run the command again to see a new dry run.",
        ),
        _ => status_failure(StatusCode::BAD_REQUEST),
    }
}

/// Explain key lookup and Forget state failures in the words used by those commands.
fn action_status_failure(path: &str, status: StatusCode) -> ActionFailure {
    if path == "/v1/actions/keys.revoke" && status == StatusCode::NOT_FOUND {
        ActionFailure::new(
            Exit::NotFound,
            "Key not found. Check the ID in `infraternal keys list`.",
        )
    } else if path == "/v1/actions/remote.host.forget" && status == StatusCode::CONFLICT {
        ActionFailure::new(
            Exit::NotAllowed,
            "This host no longer has pending cleanup. Refresh the host list.",
        )
    } else {
        status_failure(status)
    }
}

fn status_failure(status: StatusCode) -> ActionFailure {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            let (message, exit) = sign_in::invalid_api_key_diagnostic();
            ActionFailure::new(exit, message)
        }
        StatusCode::TOO_MANY_REQUESTS => ActionFailure::new(
            Exit::NotAllowed,
            "This server key has reached its action limit. Wait a minute, then retry.",
        ),
        StatusCode::NOT_FOUND => ActionFailure::new(
            Exit::NotFound,
            "The requested action or host was not found. Check the action name or host ID.",
        ),
        StatusCode::REQUEST_TIMEOUT
        | StatusCode::SERVICE_UNAVAILABLE
        | StatusCode::BAD_GATEWAY
        | StatusCode::GATEWAY_TIMEOUT => ActionFailure::new(
            Exit::Unreachable,
            "The server is unavailable. Check its address and network, then try again.",
        ),
        _ => ActionFailure::new(Exit::Failed, "The server could not complete this action."),
    }
}

async fn tls_stream(server: &Url) -> Result<tokio_openssl::SslStream<TcpStream>, ()> {
    let name = server.host_str().ok_or(())?;
    let port = server.port_or_known_default().ok_or(())?;
    let ssl = hosted_tls_connector()?
        .configure()
        .map_err(|_| ())?
        .into_ssl(name)
        .map_err(|_| ())?;
    let socket = TcpStream::connect((name, port)).await.map_err(|_| ())?;
    let mut stream = tokio_openssl::SslStream::new(ssl, socket).map_err(|_| ())?;
    Pin::new(&mut stream).connect().await.map_err(|_| ())?;
    Ok(stream)
}

/// The TLS client for hosted actions: the connector `sign-in` uses, so both trust the host's
/// public CA bundle even when the linked OpenSSL's default paths hold no roots (a vendored
/// build names its build prefix). TLS 1.3, peer and hostname verification, HTTP/1.1 ALPN.
fn hosted_tls_connector() -> Result<openssl::ssl::SslConnector, ()> {
    crate::remote::outbound_tls_connector(None).map_err(|_| ())
}

fn bearer_header(api_key: &str) -> Result<HeaderValue, ()> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(7 + api_key.len()));
    bytes.extend_from_slice(b"Bearer ");
    bytes.extend_from_slice(api_key.as_bytes());
    HeaderValue::from_bytes(&bytes).map_err(|_| ())
}

/// Keep the signed-in server's host and port for its HTTPS and WebSocket requests.
fn host_header(server: &Url) -> String {
    server[url::Position::BeforeHost..url::Position::AfterPort].to_owned()
}

/// Describe the completed hosted action without implying machine cleanup after Forget.
fn success_message(action_id: &str) -> &'static str {
    match action_id {
        "server.status" => "The server status was read.",
        "remote.host.list" => "The server host list was read.",
        "sessions.list" => "The server session list was read.",
        "people.list" => "People and open invites.",
        "security.admin-window.read" => "Browser admin window.",
        "security.admin-window.update" => "Browser admin window changed.",
        "keys.list" => "API keys.",
        "mesh.rule.explain" => "Access rule details.",
        "mesh.rule.preview" => "Access change preview.",
        "people.invite.request" => "Invite ready.",
        "people.role.request" => "Role changed.",
        "people.cancel.request" => "Invite cancelled.",
        "people.remove.request" => "Person removed.",
        "remote.host.remove" => "Access was revoked. Check the host list for cleanup.",
        "remote.host.forget" => "The host was forgotten here.",
        "ssh.start" => "Host setup completed.",
        "secrets.proxy.grant.request" => "Credential proxy grant approved.",
        "secrets.proxy.grant.revoke" => "Credential proxy revocation checked.",
        "secrets.proxy.mark" => "Credential proxy role assigned.",
        "secrets.proxy.unmark" => "Credential proxy role removed.",
        _ => "The hosted action completed.",
    }
}

/// Print a failed server action in the shared envelope, with its details and next step.
fn emit_failure(command: &str, failure: ActionFailure, json_output: bool) -> ExitCode {
    let state = match failure.exit {
        Exit::NotAllowed => CommandState::Refused,
        Exit::Unreachable => CommandState::Unknown,
        Exit::Ok => CommandState::Ready,
        _ => CommandState::Failed,
    };
    let mut result = CommandResult::new(command, state, failure.message, failure.data);
    if let Some(details) = failure.details {
        result = result.with_details(details.clone()).with_body(details);
    }
    if let Some(next) = failure.next {
        result = result.with_next_step(next);
    }
    emit(result, json_output, failure.exit)
}

/// Redact before `terminal_safe` truncates: a key cut at the length bound would otherwise
/// leave its prefix unmatched and printed.
fn scrub_failure(mut failure: ActionFailure, api_key: &str) -> ActionFailure {
    failure.message = redact(&failure.message, api_key);
    failure.details = failure
        .details
        .map(|details| terminal_safe(&redact(&details, api_key)));
    failure.data = scrub_value(failure.data, api_key);
    failure
}

fn scrub_value(mut value: Value, api_key: &str) -> Value {
    match &mut value {
        Value::String(text) => *text = terminal_safe(&redact(text, api_key)),
        Value::Array(items) => {
            for item in items {
                *item = scrub_value(std::mem::replace(item, Value::Null), api_key);
            }
        }
        Value::Object(fields) => {
            // Keys come from the server too and are printed by the human renderer.
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(key, item)| {
                    (
                        terminal_safe(&redact(&key, api_key)),
                        scrub_value(item, api_key),
                    )
                })
                .collect();
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    value
}

fn redact(text: &str, api_key: &str) -> String {
    if api_key.is_empty() {
        text.to_owned()
    } else {
        text.replace(api_key, "[redacted]")
    }
}

fn terminal_safe(text: &str) -> String {
    let mut safe = String::with_capacity(text.len().min(MAX_DIAGNOSTIC));
    for character in text.chars() {
        if safe.len() >= MAX_DIAGNOSTIC {
            break;
        }
        // A bare carriage return would let remote output overwrite the line it follows, and
        // bidi controls or invisible format characters would reorder or hide what is read.
        if character == '\n'
            || character == '\t'
            || !(character.is_control() || invisible(character))
        {
            safe.push(character);
        } else {
            let _ = write!(safe, "\\u{{{:04x}}}", u32::from(character));
        }
    }
    safe
}

/// Unicode format (Cf) characters that reorder or hide text, plus the line and paragraph
/// separators: bidi embeddings, overrides and isolates, zero-width characters, the BOM,
/// interlinear annotation marks and tag characters.
fn invisible(character: char) -> bool {
    matches!(
        u32::from(character),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Check hosted-action diagnostics, confirmation handling, and safe error output.
#[cfg(test)]
mod tests {
    use super::{
        Exit, bootstrap_event_failure, host_setup_failure, scrub_failure, scrub_value,
        status_failure,
    };
    use hyper::StatusCode;
    use serde_json::json;

    /// Plain text rendering options for the list fixtures below.
    fn plain(width: usize) -> super::RenderOptions {
        super::RenderOptions {
            terminal: false,
            color: infraternal_plugin_api::present::ColorDepth::None,
            hyperlinks: false,
            width,
        }
    }

    /// `hosts list` answers with counts and shows names, states in words and the ID last,
    /// never raw Unix timestamps (#794).
    #[test]
    fn host_list_names_hosts_and_says_when_they_were_seen() {
        let data = json!({"hosts": [
            {"id": "11111111-1111-4111-8111-111111111111", "name": "hd01", "user": "kayg",
             "os": "Rocky Linux 10", "online": true, "mode": "rootless", "added_at": 1_000},
            {"id": "22222222-2222-4222-8222-222222222222", "name": "nas", "user": "root",
             "os": "Debian", "online": false, "mode": "rootful", "last_seen": 10_000 - 7_200},
        ], "next": null});
        assert_eq!(super::host_list_message(&data), "2 hosts, 1 online.");
        let text = super::host_list_body(&data, 10_000, plain(160));
        for expected in [
            "hd01",
            "kayg",
            "online",
            "user",
            "offline, seen 2 h ago",
            "root",
            "nas",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        assert!(!text.contains("2800"), "raw timestamp: {text}");
        let header = text.lines().next().unwrap_or_default();
        assert!(header.to_lowercase().starts_with("name"), "{header}");
        assert!(header.trim_end().ends_with("ID"), "{header}");
        assert!(super::host_list_message(&json!({"hosts": []})).starts_with("No hosts yet."));
    }

    /// `people` says one role per person and marks the caller, without account IDs (#794).
    #[test]
    fn people_list_shows_roles_in_words_and_hides_account_ids() {
        let data = json!({
            "caller": "acct-1",
            "people": [
                {"id": "acct-1", "username": "kayg", "display_name": "K", "owner": true, "admin": false, "ca_pending": false},
                {"id": "acct-2", "username": "sam", "display_name": "Sam", "owner": false, "admin": false, "ca_pending": false},
            ],
            "invites": [{"id": "inv-1", "username": "alex", "admin": true, "expires": 10_000 + 2 * 86_400}],
            "max": 6,
        });
        assert_eq!(
            super::people_message(&data),
            "2 people, 1 open invite (6 places)."
        );
        let text = super::people_body(&data, 10_000, plain(120));
        for expected in [
            "Owner (you)",
            "Member",
            "alex",
            "invited, expires in 2 d",
            "Admin",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        for hidden in ["acct-1", "acct-2", "inv-1"] {
            assert!(!text.contains(hidden), "{hidden}: {text}");
        }
    }

    /// `hosts remove <name>` finds the one host with that name, says not found for none,
    /// and refuses several, listing their IDs, without echoing the name (#794).
    #[test]
    fn host_names_resolve_to_exactly_one_id() {
        let list = json!({"hosts": [
            {"id": "11111111-1111-4111-8111-111111111111", "name": "hd01"},
            {"id": "22222222-2222-4222-8222-222222222222", "name": "nas"},
            {"id": "33333333-3333-4333-8333-333333333333", "name": "NAS"},
        ]});
        assert_eq!(
            super::host_id_by_name(&list, "HD01").ok().as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        let Err(none) = super::host_id_by_name(&list, "ghost") else {
            panic!("an unknown name must not resolve");
        };
        assert_eq!(none.exit, super::Exit::NotFound);
        assert!(!none.message.contains("ghost"), "{}", none.message);
        assert_eq!(none.next.as_deref(), Some("infraternal hosts list"));
        let Err(several) = super::host_id_by_name(&list, "nas") else {
            panic!("an ambiguous name must not resolve");
        };
        assert_eq!(several.exit, super::Exit::Usage);
        assert_eq!(
            several.message,
            "2 hosts have that name. Run the command again with one of their IDs."
        );
        let details = several.details.unwrap_or_default();
        assert!(
            details.contains("22222222-2222-4222-8222-222222222222"),
            "{details}"
        );
        assert!(
            details.contains("33333333-3333-4333-8333-333333333333"),
            "{details}"
        );
        assert!(super::is_host_name("build-std.vpn"));
        assert!(!super::is_host_name("rm -rf"));
        assert!(!super::is_host_name(""));
    }

    /// An invite whose time is up reads "invite expired", never "expires in 0 min" (#794).
    #[test]
    fn an_expired_invite_says_so() {
        assert_eq!(super::invite_state(10_000, 10_000), "invite expired");
        assert_eq!(super::invite_state(9_000, 10_000), "invite expired");
        assert_eq!(
            super::invite_state(10_000 + 600, 10_000),
            "invited, expires in 10 min"
        );
        assert_eq!(
            super::invite_state(10_000 + 2 * 3_600, 10_000),
            "invited, expires in 2 h"
        );
    }

    /// The admin window answers in a sentence with its length.
    #[test]
    fn admin_window_is_an_answer() {
        assert_eq!(
            super::admin_window_message(
                &json!({"admin_window_minutes": 60}),
                "security.admin-window.read"
            ),
            "A browser keeps admin rights for 1 hour after a passkey sign-in."
        );
        assert_eq!(
            super::admin_window_message(
                &json!({"admin_window_minutes": 45}),
                "security.admin-window.update"
            ),
            "A browser now keeps admin rights for 45 minutes after a passkey sign-in."
        );
    }

    /// Not signed in names the server and gives the exact sign-in command (#794).
    #[test]
    fn missing_key_names_the_server_and_the_sign_in_command() {
        let failure = super::credential_failure(
            crate::sign_in::ApiCredentialError::Missing,
            Some("https://infra.example.org"),
        );
        assert_eq!(
            failure.message,
            "This device is not signed in to https://infra.example.org. Sign in once and approve with your passkey."
        );
        assert_eq!(
            failure.next.as_deref(),
            Some("infraternal sign-in https://infra.example.org")
        );
        let unknown = super::credential_failure(crate::sign_in::ApiCredentialError::Missing, None);
        assert!(
            unknown
                .next
                .is_some_and(|next| next.starts_with("infraternal sign-in"))
        );
    }

    /// The public command can preview a key revoke without sending confirmation.
    #[test]
    fn key_revoke_cli_accepts_a_review_only_request() {
        use crate::cli::{actions::registry_for, command_tree};
        let id = "a".repeat(64);
        let registry = registry_for(Some("keys")).expect("key command registry");
        let matches = command_tree::build(&registry)
            .try_get_matches_from(["infraternal", "keys", "revoke", &id, "--dry-run"])
            .expect("key review-only command");
        let selected = command_tree::selected(&matches);
        let input = super::command_input(infraternal_plugin_api::KEYS_REVOKE, selected.matches);
        assert_eq!(
            input.ok(),
            Some(json!({"id":id,"yes":false,"dry_run":true}))
        );
    }

    /// A narrow table keeps the exact key ID available for the revoke command.
    #[test]
    fn key_inventory_keeps_copyable_ids_in_narrow_tables() {
        let id = "a".repeat(64);
        let row = json!({
            "id": id,
            "device": "automation runner",
            "scopes": ["hosts:read", "sessions:read", "status:read", "keys:read", "keys:write"],
            "expires_at": 1_800_000_000,
        });
        let options = super::RenderOptions {
            terminal: true,
            color: infraternal_plugin_api::present::ColorDepth::None,
            hyperlinks: false,
            width: 40,
        };
        let text = super::key_list_body(&json!({"keys":[row, row]}), options);
        assert_eq!(text.matches(&id).count(), 2);
    }

    /// Keep expired and revoked key refusals consistent with the shared sign-in guidance.
    #[test]
    fn expired_or_revoked_key_uses_the_shared_d303_diagnostic() {
        let failure = status_failure(StatusCode::FORBIDDEN);
        let (message, exit) = super::sign_in::invalid_api_key_diagnostic();
        assert_eq!(failure.exit, exit);
        assert_eq!(failure.message, message);
        assert_eq!(failure.exit, Exit::NotAllowed);
    }

    /// A typo in a People command gets a diagnostic about its target.
    #[test]
    fn unknown_people_username_has_a_name_diagnostic() {
        let failure = super::people_request_failure(br#"{"code":"people_person_not_found"}"#);
        assert_eq!(failure.exit, Exit::NotFound);
        assert!(failure.message.starts_with("No person has that username."));
    }

    /// Every hosted People request retains the exact action and target through CLI parsing.
    #[test]
    #[cfg(feature = "plugin-server")]
    fn every_people_command_encodes_the_registered_approval_request() {
        use crate::cli::{actions::registry, command_tree};
        use infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS;

        let registry = registry().expect("action registry");
        for (kind, definition) in PEOPLE_APPROVAL_ACTIONS {
            let path = ["people", kind];
            let mut args = vec!["infraternal", "people", kind, "fixture_person"];
            let expected = match kind {
                "invite" => {
                    args.push("--admin");
                    json!({"kind":kind,"username":"fixture_person","role":"admin"})
                }
                "role" => {
                    args.push("member");
                    json!({"kind":kind,"username":"fixture_person","role":"member"})
                }
                _ => json!({"kind":kind,"username":"fixture_person"}),
            };
            let matches = command_tree::build(&registry)
                .try_get_matches_from(args)
                .expect("People command");
            let command = command_tree::selected(&matches);
            assert_eq!(command.path, path);
            let registered = registry.find(&path).expect("registered People command");
            let hosted = registered.action.hosted.expect("hosted People command");
            assert_eq!(hosted.id, definition.id);
            assert!(hosted.fresh_passkey);
            assert_eq!(
                super::command_input(definition, command.matches)
                    .unwrap_or_else(|failure| panic!("People payload: {}", failure.message)),
                expected
            );
        }
    }

    /// Cleanup completing between review and commit gives a host-state refusal.
    #[test]
    fn forget_state_conflict_does_not_blame_the_api_key() {
        let path = "/v1/actions/remote.host.forget";
        let failure = super::action_status_failure(path, StatusCode::CONFLICT);
        assert_eq!(failure.exit, Exit::NotAllowed);
        assert_eq!(
            failure.message,
            "This host no longer has pending cleanup. Refresh the host list."
        );
        assert_eq!(
            super::action_status_failure(path, StatusCode::FORBIDDEN).message,
            status_failure(StatusCode::FORBIDDEN).message,
            "authentication refusals keep the shared key diagnostic"
        );
        assert_eq!(
            super::action_status_failure("/v1/actions/remote.host.remove", StatusCode::CONFLICT)
                .message,
            status_failure(StatusCode::CONFLICT).message,
            "other actions must not report a Forget refusal"
        );
    }

    /// D28: the dry run's token is taken out of what is printed, and the real call repeats the
    /// reviewed input with it. Without a terminal or `--yes` nothing is confirmed.
    #[test]
    fn removal_sends_the_reviewed_input_with_its_token_and_never_prints_it() {
        let mut review = json!({
            "dry_run": true, "host": "host.example", "review_token": "fixture-review-token",
            "review_expires_in": 120,
        });
        let token = super::take_review_token(&mut review).expect("token");
        assert_eq!(review, json!({"dry_run": true, "host": "host.example"}));
        let input = json!({"host_id": "00000000-0000-0000-0000-000000000001", "dry_run": true});
        assert_eq!(
            super::confirmed_removal(input, token.as_str()),
            json!({
                "host_id": "00000000-0000-0000-0000-000000000001",
                "dry_run": false,
                "review_token": "fixture-review-token",
            })
        );
        assert!(
            !super::confirm_removal(&review, false, true),
            "--json needs --yes"
        );
        assert!(super::confirm_removal(&review, true, true));
    }

    #[test]
    fn a_refused_review_says_nothing_was_removed() {
        for code in ["review_required", "review_invalid"] {
            let failure = super::bad_request_failure(json!({"error": code}).to_string().as_bytes());
            assert!(failure.message.contains("nothing was removed"), "{code}");
        }
        let failure = super::bad_request_failure(b"{}");
        assert_eq!(
            failure.message,
            status_failure(StatusCode::BAD_REQUEST).message
        );
    }

    /// Found on the test server (#303, J94e): `sign-in` reached it but every hosted action
    /// said "could not be reached securely". Shipping builds link a vendored OpenSSL whose
    /// default paths name its build prefix, so they hold no roots on the host. Hosted actions
    /// must load the host's public CA bundle, the same trust `sign-in` uses. The child run
    /// points OpenSSL's defaults at nothing, so only explicitly loaded roots count.
    #[test]
    fn hosted_actions_trust_the_host_ca_bundle() {
        if infraternal_plugin_api::tls_roots::first_present().is_none() {
            return;
        }
        let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "cli::api_actions::tests::hosted_trust_probe",
                "--ignored",
                "--test-threads=1",
            ])
            .env(
                "SSL_CERT_FILE",
                "/nonexistent/infraternal-no-default-roots.pem",
            )
            .env("SSL_CERT_DIR", "/nonexistent/infraternal-no-default-roots")
            .output()
            .expect("run the trust probe");
        let output = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && output.contains("1 passed"),
            "hosted actions have no trust roots without OpenSSL's defaults:\n{output}"
        );
    }

    /// Run only by `hosted_actions_trust_the_host_ca_bundle`, with OpenSSL's defaults unset.
    #[test]
    #[ignore = "child of hosted_actions_trust_the_host_ca_bundle"]
    fn hosted_trust_probe() {
        let ssl = super::hosted_tls_connector()
            .expect("hosted TLS connector")
            .configure()
            .expect("TLS configuration")
            .into_ssl("ssh.kayg.org")
            .expect("TLS session");
        assert!(!ssl.ssl_context().cert_store().all_certificates().is_empty());
    }

    #[test]
    fn rate_limited_bootstrap_event_uses_d303_not_allowed() {
        let failure = bootstrap_event_failure(json!({"error":"rate_limited"}));
        assert_eq!(failure.exit, Exit::NotAllowed);
        assert!(failure.message.contains("Wait a minute"));
        assert_eq!(failure.data, json!({"error":"rate_limited"}));
    }

    #[test]
    fn add_host_failure_keeps_captured_stderr_and_redacts_key_material() {
        let key = "fixture-api-key-never-print";
        let failure = host_setup_failure(json!({
            "step":"failed",
            "message":"Remote setup failed",
            "failure":{
                "kind":"install",
                "message":"SSH command failed",
                "captured_stderr":format!("Permission denied for {key}")
            }
        }));
        let failure = scrub_failure(failure, key);
        let details = failure.details.unwrap();
        assert!(details.contains("Captured remote setup stderr:"));
        assert!(details.contains("Permission denied for [redacted]"));
        assert!(!details.contains(key));
        assert!(!serde_json::to_string(&failure.data).unwrap().contains(key));
    }

    /// J137 P3-2: server-supplied text cannot reorder or hide what the operator reads. Bidi
    /// overrides, invisible format characters and escapes are shown as code points, in
    /// values and in object keys alike.
    #[test]
    fn bidi_invisible_and_escape_characters_are_escaped_in_values_and_keys() {
        let key = "fixture-api-key-never-print";
        let failure = host_setup_failure(json!({
            "step":"failed",
            "message":"Remote setup failed",
            "failure":{
                "kind":"install",
                "message":"SSH command failed",
                "captured_stderr":format!("ok\u{202e}txt.exe \u{1b}[2J\u{2066}x\u{200b}y\u{feff}z {key}")
            }
        }));
        let details = scrub_failure(failure, key).details.unwrap();
        for hidden in ['\u{202e}', '\u{1b}', '\u{2066}', '\u{200b}', '\u{feff}'] {
            assert!(!details.contains(hidden), "{hidden:?} reached the terminal");
        }
        assert!(details.contains("\\u{202e}"));
        assert!(details.contains("\\u{001b}"));
        assert!(!details.contains(key));

        let data = scrub_value(
            json!({format!("na\u{202e}me\u{1b}]0;{key}"): {"inner\u{2069}": "v\u{2028}"}}),
            key,
        );
        let printed = serde_json::to_string(&data).unwrap();
        for hidden in ['\u{202e}', '\u{1b}', '\u{2069}', '\u{2028}'] {
            assert!(
                !printed.contains(hidden),
                "{hidden:?} survived in {printed}"
            );
        }
        assert!(!printed.contains(key));
    }
}
