//! Manage subnet routes (D197 M3, #580) and publish nodes (#640) from the server machine (D400).
//!
//! | command | action |
//! |---|---|
//! | `routes` | `mesh.route.list` |
//! | `routes approve <NODE> <NETWORK> [--keep-source]` | `mesh.route.approve` |
//! | `routes revoke <ROUTE>` | `mesh.route.revoke` |
//! | `publish node list` | `mesh.publish.assignment.list` |
//! | `publish node mark <NODE>` | `mesh.publish.assignment.mark` |
//! | `publish node unmark <NODE>` | `mesh.publish.assignment.unmark` |
//!
//! Like `server update`, these are a thin client over the running server's own actions, reached
//! through its private control socket ([`infraternal_server::release_control`]) on the server
//! machine, as root or the account the server runs as, with no passkey (D400). The publish node
//! commands also run from another machine with `--server` and a signed-in key (`mesh:read`,
//! `mesh:write`; D410), through the same check ([`crate::governed_channel`]). Subnet approvals
//! from the web app and other devices use the owner's fresh passkey.
//!
//! `NODE` is a mesh name or node number. A name is resolved from the route list itself, so only a
//! machine that advertises something can be named, and an unknown or ambiguous name is refused
//! before anything is sent. A refused approval (an overlap, an unroutable network) prints the
//! server's sentence and exits with a usage error.
use crate::cli::output::{CommandResult, CommandState, Exit, emit};
use crate::governed_channel::ServerChannel;
use infraternal_plugin_api::ActionPermission;
use infraternal_plugin_mesh::publish_node_api::{
    LIST as PUBLISH_LIST, MARK, UNMARK, valid_selector,
};
use infraternal_server::release_control::{CallError, call};
use serde_json::{Value, json};
use std::{path::Path, process::ExitCode};

/// Run an operator route or publish node command over the server control socket.
pub(crate) fn run(
    definition: &infraternal_plugin_api::ActionDefinition,
    matches: &clap::ArgMatches,
    json_output: bool,
) -> ExitCode {
    let command = definition.command.join(" ");
    let data = crate::server_data_directory(
        matches.get_one::<String>("data").map(String::as_str),
        infraternal_status::Roots::detect,
    );
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return refuse(
            &command,
            json_output,
            "The command could not start its async runtime.",
            "Free some memory or threads on this machine, then run it again.",
            Exit::Failed,
        );
    };
    let action = match &definition.contract.permission {
        ActionPermission::One(action) => action.as_str(),
        ActionPermission::Any { .. } => "",
    };
    // The publish node commands choose their server; the route commands are local only.
    let publish = definition
        .hosted
        .filter(|hosted| matches!(hosted.id, PUBLISH_LIST | MARK | UNMARK))
        .map(|hosted| {
            ServerChannel::open(matches)
                .and_then(|channel| channel.require(hosted).map(|()| channel))
        });
    let result = crate::block_on(&runtime, async {
        if let Some(channel) = publish {
            let channel = channel?;
            let node = matches
                .try_get_one::<String>("node")
                .ok()
                .flatten()
                .map_or("", String::as_str);
            return if action == PUBLISH_LIST {
                publish_nodes(&channel).await
            } else {
                change_publish_node(&channel, action, node).await
            };
        }
        match action {
            "mesh.route.approve" => {
                let node = matches
                    .get_one::<String>("node")
                    .map(String::as_str)
                    .unwrap_or_default();
                let network = matches
                    .get_one::<String>("network")
                    .map(String::as_str)
                    .unwrap_or_default();
                approve(
                    &data,
                    node,
                    network,
                    matches.try_get_one::<bool>("keep_source").ok().flatten() == Some(&true),
                )
                .await
            }
            "mesh.route.revoke" => {
                let route = matches.get_one::<i64>("route").copied().unwrap_or(0);
                revoke(&data, route).await
            }
            "mesh.route.list" => list(&data).await,
            _ => Err((
                "The command has no local server action.".into(),
                "",
                Exit::Failed,
            )),
        }
    });
    match result {
        Ok((message, body, data)) => {
            let result = CommandResult::new(&command, CommandState::Ready, message, data);
            let result = if action == MARK {
                result.with_body(body)
            } else {
                result.with_panel(body)
            };
            emit(result, json_output, Exit::Ok)
        }
        Err((message, next, exit)) => refuse(&command, json_output, &message, next, exit),
    }
}

/// A command's printable answer: the sentence, the aligned lines, and the envelope's data.
type Answer = Result<(String, String, Value), (String, &'static str, Exit)>;

/// Print a refusal or failure with its next step and return its exit code.
fn refuse(command: &str, json_output: bool, message: &str, next: &str, exit: Exit) -> ExitCode {
    let state = if matches!(exit, Exit::NotAllowed | Exit::Usage) {
        CommandState::Refused
    } else {
        CommandState::Failed
    };
    emit(
        CommandResult::new(command, state, message, json!({})).with_next_step(next),
        json_output,
        exit,
    )
}

/// Map a control-socket failure to its sentence, next step and exit code.
fn from_call(error: CallError) -> (String, &'static str, Exit) {
    match error {
        CallError::NotRunning => (
            "No running server answered in that data directory.".into(),
            "Start the server, or pass --data with the data directory of the running server.",
            Exit::Unreachable,
        ),
        CallError::NotAllowed => (
            "Only root or the account the server runs as may manage subnet routes here.".into(),
            "Run it as root on the server machine, for example with sudo.",
            Exit::NotAllowed,
        ),
        CallError::Closed => (
            "The running server closed the connection without answering.".into(),
            "A server older than this command has no route controls; check its version with infraternal --version.",
            Exit::Unreachable,
        ),
        CallError::Refused(reason) if reason == "invalid input" => (
            "The server did not accept those inputs.".into(),
            "See infraternal server mesh routes --help.",
            Exit::Usage,
        ),
        CallError::Refused(reason) if reason == "not found" => (
            "No approved route has that number.".into(),
            "List the routes with infraternal server mesh routes.",
            Exit::NotFound,
        ),
        CallError::Refused(reason) => (
            format!("The server refused: {reason}."),
            "List the routes with infraternal server mesh routes.",
            Exit::Failed,
        ),
        CallError::Challenge(_) => (
            "The server requires approval.".into(),
            "Complete the requested approval, then run the command again.",
            Exit::NotAllowed,
        ),
        CallError::Broken => (
            "The server's answer could not be read.".into(),
            "Run it again; if it keeps failing, check the server's log.",
            Exit::Failed,
        ),
    }
}

/// `routes`: every advertised network as a table.
async fn list(data: &Path) -> Answer {
    let value = call(data, "mesh.route.list", &json!({}))
        .await
        .map_err(from_call)?;
    let routes = value["routes"].as_array().cloned().unwrap_or_default();
    let rows: Vec<Vec<String>> = routes
        .iter()
        .map(|route| {
            let mut state = route["state"].as_str().unwrap_or("?").to_owned();
            if let Some(reason) = route["refused"].as_str() {
                state = format!("{state}; cannot be approved: {reason}");
            } else if route["state"] != "waiting for approval" && route["masquerade"] == false {
                state.push_str("; keeps source addresses");
            }
            vec![
                route["route_id"].to_string(),
                route["node"].as_str().unwrap_or("?").to_owned(),
                route["network"].as_str().unwrap_or("?").to_owned(),
                state,
            ]
        })
        .collect();
    let waiting = routes
        .iter()
        .filter(|route| route["state"] == "waiting for approval")
        .count();
    let message = if routes.is_empty() {
        "No machine advertises a network.".to_owned()
    } else {
        format!("{} networks, {waiting} waiting for approval.", routes.len())
    };
    let body = infraternal_plugin_api::present::table(
        &["Route", "Machine", "Network", "State"],
        &rows,
        2,
        crate::cli::output::RenderOptions::detect(false).usable_width(),
        None,
    );
    Ok((message, body, value))
}

/// `routes approve`: resolve the machine, then ask the server.
async fn approve(data: &Path, node: &str, network: &str, keep_source: bool) -> Answer {
    let network: infraternal_plugin_mesh::policy::networks::Network = network.parse().map_err(
        |error: infraternal_plugin_mesh::policy::networks::ParseNetworkError| {
            (
                format!("{error}."),
                "Write the network as address/prefix, such as 192.168.1.0/24.",
                Exit::Usage,
            )
        },
    )?;
    let node_id = if let Ok(id) = node.parse::<u64>() {
        id
    } else {
        let listed = call(data, "mesh.route.list", &json!({}))
            .await
            .map_err(from_call)?;
        let ids: std::collections::BTreeSet<u64> = listed["routes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|route| route["node"].as_str() == Some(node))
            .filter_map(|route| route["node_id"].as_u64())
            .collect();
        match ids.len() {
            1 => ids.into_iter().next().unwrap_or_default(),
            0 => {
                return Err((
                    format!("No machine named {node} advertises a network."),
                    "List the routes with infraternal server mesh routes.",
                    Exit::NotFound,
                ));
            }
            _ => {
                return Err((
                    format!("More than one machine is named {node}."),
                    "Name the machine by its node number from infraternal server mesh routes --json.",
                    Exit::Usage,
                ));
            }
        }
    };
    let value = call(
        data,
        "mesh.route.approve",
        &json!({"node_id": node_id, "network": network, "masquerade": !keep_source}),
    )
    .await
    .map_err(from_call)?;
    if value["state"] == "refused" {
        return Err((
            format!(
                "{network} cannot be approved: {}.",
                value["reason"].as_str().unwrap_or("refused")
            ),
            "List the routes with infraternal server mesh routes.",
            Exit::Usage,
        ));
    }
    let how = if keep_source {
        "peers keep their mesh addresses"
    } else {
        "traffic is masqueraded"
    };
    Ok((
        format!("Approved {network} (route {}); {how}.", value["route_id"]),
        String::new(),
        value,
    ))
}

/// `routes revoke`: ask the server to stop routing one approval.
async fn revoke(data: &Path, route: i64) -> Answer {
    if route < 1 {
        return Err((
            "Give the route number from infraternal server mesh routes.".into(),
            "infraternal server mesh routes",
            Exit::Usage,
        ));
    }
    let value = call(data, "mesh.route.revoke", &json!({"route_id": route}))
        .await
        .map_err(from_call)?;
    Ok((
        format!(
            "Revoked route {route}; {} arrows to it were removed.",
            value["arrows_removed"]
        ),
        String::new(),
        value,
    ))
}

/// List assigned nodes, including assignments that the target has yet to receive.
async fn publish_nodes(channel: &ServerChannel) -> Answer {
    let failed = |error| from_publish_node_call(channel, error);
    let mut publish_nodes = Vec::new();
    let mut after = 0;
    loop {
        let mut page = channel
            .call(PUBLISH_LIST, &json!({"after": after}))
            .await
            .map_err(failed)?;
        let Value::Array(mut page_nodes) = page["publish_nodes"].take() else {
            return Err(failed(CallError::Broken));
        };
        publish_nodes.append(&mut page_nodes);
        let Some(next) = page["next_after"].as_i64() else {
            break;
        };
        if next <= after {
            return Err(failed(CallError::Broken));
        }
        after = next;
    }
    let rows: Vec<_> = publish_nodes
        .iter()
        .map(|node| {
            vec![
                node["node_id"].to_string(),
                node["name"].as_str().unwrap_or("?").to_owned(),
                match node["linux_source"].as_str() {
                    Some("verified") => "Linux",
                    Some("reported") => "Linux (reported by the node)",
                    _ => "Unknown",
                }
                .to_owned(),
            ]
        })
        .collect();
    let body = infraternal_plugin_api::present::table(
        &["Node", "Machine", "Operating system"],
        &rows,
        2,
        crate::cli::output::RenderOptions::detect(false).usable_width(),
        None,
    );
    let message = if rows.is_empty() {
        "No publish nodes are assigned.".to_owned()
    } else {
        format!("Publish nodes assigned: {}.", rows.len())
    };
    Ok((message, body, json!({"publish_nodes":publish_nodes})))
}

/// Change one assignment using the same resolved node identity for reads and writes.
async fn change_publish_node(channel: &ServerChannel, action: &str, node: &str) -> Answer {
    if !valid_selector(node) {
        return Err(from_publish_node_call(
            channel,
            CallError::Refused("invalid input".into()),
        ));
    }
    let value = channel
        .call(action, &json!({"node":node}))
        .await
        .map_err(|error| from_publish_node_call(channel, error))?;
    let name = value["publish_node"]["name"].as_str().unwrap_or(node);
    let message = if value["assigned"] == true {
        format!("{name} is a publish node.")
    } else {
        format!("Publish role cleared for {name}.")
    };
    let body = if action == MARK && value["publish_node"]["linux_source"] == "reported" {
        "The server could not verify the operating system itself.\n".to_owned()
    } else {
        String::new()
    };
    Ok((message, body, value))
}

/// Explain a role-management failure with the shared D303 exit codes. The node's own refusals
/// read the same on both channels; authority and transport failures use the channel's words.
fn from_publish_node_call(
    channel: &ServerChannel,
    error: CallError,
) -> (String, &'static str, Exit) {
    const HELP: &str = "See infraternal publish node --help.";
    let about_the_node = matches!(
        &error,
        CallError::Refused(reason)
            if matches!(reason.as_str(), "invalid input" | "not found" | "publish node ineligible" | "mesh unavailable")
    );
    if !about_the_node && let Some(explained) = channel.explain(&error) {
        return explained;
    }
    match error {
        CallError::NotAllowed => (
            "The server refused: not permitted.".into(),
            "Only root or the account the server runs as may manage publish node assignments. Run it on the server machine as one of them.",
            Exit::NotAllowed,
        ),
        CallError::Closed => (
            "The server closed the connection without answering.".into(),
            "Check that the running server supports publish node assignments.",
            Exit::Unreachable,
        ),
        CallError::Refused(reason) => match reason.as_str() {
            "not an update action" => (
                "The running server does not support publish node assignments.".into(),
                "Update the server, then run the command again.",
                Exit::Unreachable,
            ),
            "invalid input" => (
                "The server did not accept the node selector.".into(),
                "Use a mesh name or node number that identifies exactly one node.",
                Exit::Usage,
            ),
            "not found" => (
                "No mesh node matches that selector.".into(),
                HELP,
                Exit::NotFound,
            ),
            // The local operator needs no grant (D400); only a server without an owner, whom
            // a change is recorded for, refuses it.
            "not permitted" => (
                "The server refused: not permitted.".into(),
                "Finish setting up the server owner first, then run the command again.",
                Exit::NotAllowed,
            ),
            "publish node ineligible" => (
                "Only a Linux node installed as root can become a publish node.".into(),
                "Choose an eligible mesh node.",
                Exit::Usage,
            ),
            "mesh unavailable" => (
                "Mesh is unavailable on this server.".into(),
                HELP,
                Exit::Unreachable,
            ),
            _ => (format!("The server refused: {reason}."), HELP, Exit::Failed),
        },
        other => from_call(other),
    }
}

#[cfg(test)]
mod publish_tests {
    //! Pin Publish's local usage errors and the older-server reply (#640).

    use super::*;

    /// The local channel with no server behind it.
    fn no_server() -> ServerChannel {
        ServerChannel::Local("/".into())
    }

    /// A selector larger than the server frame fails as usage even with the server off.
    #[tokio::test]
    async fn publish_node_rejects_oversized_selector_before_contacting_the_server() {
        let result = change_publish_node(&no_server(), MARK, &"x".repeat(4096)).await;
        assert!(matches!(result, Err((_, _, Exit::Usage))));
    }

    /// A running server that predates Publish explains why the command is unavailable.
    #[test]
    fn publish_node_explains_older_server_refusal() {
        let (message, _, exit) = from_publish_node_call(
            &no_server(),
            CallError::Refused("not an update action".into()),
        );
        assert!(message.contains("does not support publish node assignments"));
        assert_eq!(exit, Exit::Unreachable);
    }
}
