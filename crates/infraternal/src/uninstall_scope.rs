//! `infraternal uninstall` with a scope (#1126, D552): `--agent` removes the infraternal agent
//! install on this device, `--server` removes what a system `server init` recorded, and `--all`
//! does both. With no scope it changes nothing: it lists what is installed here and the exact
//! command for each choice, then exits with the usage status, so a script that leaves the scope
//! out never removes something it didn't name.
//!
//! - `--agent` is the infraternal agent's own removal ([`super::run`]): its review, consent,
//!   elevation for a system install and the server's receipt, unchanged.
//! - `--server` is `server init`'s record-driven removal ([`crate::install::uninstall`]), every
//!   keep rule unchanged. `server uninstall` is gone, with no alias (D548).
//! - `--all` runs as root, since the server step reads init's record, which only root may read.
//!   It removes the infraternal agent first, while the server still runs, so the infraternal
//!   agent gets the server's real retirement receipt; then the server step finds no infraternal
//!   agent left and takes the command copy in the same pass (#1064's co-install rule keeps the
//!   copy only while an infraternal agent uses it). A failed infraternal agent step stops before
//!   the server is touched ([`remove_all`]). One review and one consent cover every step.
//!
//! `--server` shares its clap id with the global `--server <origin>` (the signed-in server other
//! commands take): clap adds a global to a subcommand only when the subcommand has no argument
//! with that id, so sharing the id is what keeps two `--server` options off `uninstall`. A root
//! `infraternal --server <origin> uninstall` still copies the address into that id, so
//! [`choose`] reads the flag with `try_get_one` and refuses an address.
//!
//! `--dry-run` and `--yes` mean what they mean for each scope alone. `--system` and
//! `--keep-state` choose how the infraternal agent is removed, so they don't go with `--server`;
//! `--all` always removes the infraternal agent's system service, so it takes `--keep-state`
//! but not `--system` ([`choose`]).
//!
//! A per-user server (`server init --user`) writes no record, so `--server` doesn't cover it;
//! the listing names it and says so (#1123).

use crate::cli::output::{CommandResult, CommandState, Exit, emit};
use serde_json::{Value, json};
use std::process::ExitCode;

/// Which installs one `uninstall` run removes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// `--agent`: the infraternal agent install.
    Agent,
    /// `--server`: what a system `server init` recorded.
    Server,
    /// `--all`: the infraternal agent, then the server.
    All,
}

/// What one `uninstall` command line asks for, before anything is looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    /// No scope: list what is installed and the commands, change nothing.
    List,
    /// A command line uninstall won't act on, and why.
    Refuse(String),
    /// Remove this scope.
    Run(Scope),
}

/// Read the scope flags: none lists, exactly one runs, more than one is refused, and the
/// infraternal agent's own choices (`--system`, `--keep-state`) are refused with `--server`.
pub(crate) fn choose(matches: &clap::ArgMatches) -> Choice {
    let flag = |name| matches.get_flag(name);
    // `--server` is parsed under the global `--server <ORIGIN>`'s id (see the command tree's
    // `UNINSTALL_SERVER_ID`). A root `--server <ORIGIN>` before `uninstall` copies its text into
    // that id, which then isn't a flag: uninstall uses no signed-in server, so that is refused.
    let Ok(server) = matches.try_get_one::<bool>(crate::cli::command_tree::UNINSTALL_SERVER_ID)
    else {
        return Choice::Refuse(
            "uninstall removes installs on this device and uses no signed-in server, so it \
             takes no --server address. Use --server alone to remove the server."
                .to_owned(),
        );
    };
    let server = server.copied().unwrap_or(false);
    let scope = match (flag("agent"), server, flag("all")) {
        (false, false, false) => return Choice::List,
        (true, false, false) => Scope::Agent,
        (false, true, false) => Scope::Server,
        (false, false, true) => Scope::All,
        _ => return Choice::Refuse("Choose one of --agent, --server or --all.".to_owned()),
    };
    if scope == Scope::Server && (flag("system") || flag("keep_state")) {
        return Choice::Refuse(
            "--system and --keep-state choose how the infraternal agent is removed, so they \
             don't go with --server."
                .to_owned(),
        );
    }
    if scope == Scope::All && flag("system") {
        return Choice::Refuse(
            "--all always removes the infraternal agent's system service, so it takes no \
             --system."
                .to_owned(),
        );
    }
    Choice::Run(scope)
}

/// `infraternal uninstall`: list what is installed when no scope is given, refuse a command
/// line it won't act on, otherwise run the chosen scope.
pub(crate) fn run(matches: &clap::ArgMatches, json: bool) -> ExitCode {
    match choose(matches) {
        Choice::List => {
            let (result, exit) = listing(Installed::detect());
            emit(result, json, exit)
        }
        Choice::Refuse(why) => usage(&why, json),
        Choice::Run(Scope::Agent) => super::run(matches, json),
        Choice::Run(Scope::Server) => server::run(matches, json),
        Choice::Run(Scope::All) => server::all(matches, json),
    }
}

/// A command line `uninstall` won't act on; nothing was changed.
fn usage(why: &str, json: bool) -> ExitCode {
    emit(
        CommandResult::new("uninstall", CommandState::Refused, why, json!({}))
            .with_next_step("Run infraternal uninstall alone to see what is installed here."),
        json,
        Exit::Usage,
    )
}

/// Where one kind of install was found: the system service manager, this account's, both or
/// neither.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Found {
    /// Installed system-wide.
    pub(crate) system: bool,
    /// Installed for this account only.
    pub(crate) user: bool,
}

/// What `uninstall` with no scope found on this device. It reads only what any account may
/// read: whether init's record file is there, and the service units status finds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Installed {
    /// `system`: a system server's record (`/var/lib/infraternal/server-install.json`) is
    /// there. `user`: a per-user server unit of this account, which `--server` doesn't cover
    /// (#1123).
    pub(crate) server: Found,
    /// The infraternal agent's system service, and this account's own.
    pub(crate) agent: Found,
}

impl Installed {
    /// Look at this device: init's record, and the units status discovery finds. A unit's
    /// activity isn't asked for, so this never waits on a service manager.
    fn detect() -> Self {
        use infraternal_status::{Activity, Kind, Scope as Manager};
        let status =
            infraternal_status::probe(&infraternal_status::Roots::detect(), &[], &|_, _| {
                Activity::Unknown
            });
        let has = |manager: Manager, kind: Kind| {
            status
                .units
                .iter()
                .any(|(unit, _)| unit.scope == manager && unit.kind == kind)
        };
        Self {
            server: Found {
                system: server::recorded(),
                user: has(Manager::User, Kind::Server),
            },
            agent: Found {
                system: has(Manager::System, Kind::Agent),
                user: has(Manager::User, Kind::Agent),
            },
        }
    }
}

/// The result `uninstall` with no scope prints: what is installed here and the exact command
/// for each choice, and the usage exit status, never success: it removed nothing, so a script
/// that forgot the scope must not read it as done.
pub(crate) fn listing(installed: Installed) -> (CommandResult<Value>, Exit) {
    let mut lines = Vec::new();
    let mut commands = Vec::new();
    let mut choice = |line: String, command: &str| {
        lines.push(format!("{line}: {command}"));
        commands.push(command.to_owned());
    };
    if installed.server.system {
        choice(
            "The server, as server init --system recorded it".to_owned(),
            "sudo infraternal uninstall --server",
        );
    }
    if installed.agent.system {
        choice(
            "The infraternal agent's system service".to_owned(),
            "infraternal uninstall --agent --system",
        );
    }
    if installed.agent.user {
        choice(
            "Your own infraternal agent service".to_owned(),
            "infraternal uninstall --agent",
        );
    }
    if installed.server.system && installed.agent.system {
        choice(
            "Both the server and the infraternal agent's system service".to_owned(),
            "sudo infraternal uninstall --all",
        );
    }
    if installed.server.user {
        lines.push(
            "A per-user server (server init --user) runs for your account. uninstall --server \
             removes only a server set up with server init --system, so it doesn't remove this \
             one."
                .to_owned(),
        );
    }
    let message = if commands.is_empty() {
        "Nothing was removed: uninstall needs --agent, --server or --all, and found nothing \
         it removes on this device."
    } else {
        "Nothing was removed: uninstall needs --agent, --server or --all. Found on this device:"
    };
    let mut result = CommandResult::new(
        "uninstall",
        CommandState::Stopped,
        message,
        json!({
            "installed": {
                "server": installed.server.system,
                "user_server": installed.server.user,
                "agent_system": installed.agent.system,
                "agent_user": installed.agent.user,
            },
            "commands": commands,
        }),
    );
    if !lines.is_empty() {
        result = result.with_body(lines.join("\n") + "\n");
    }
    if !commands.is_empty() {
        result = result
            .with_next_step("Run one of these; add --dry-run first to see what it would remove.");
    }
    (result, Exit::Usage)
}

/// What `--all` removed, step by step.
#[derive(Debug)]
#[cfg(all(feature = "plugin-server", feature = "release", target_os = "linux"))]
pub(crate) struct AllDone<O, A> {
    /// The infraternal agent's removal, when one was installed.
    pub(crate) agent: Option<A>,
    /// The server step, when a server was recorded.
    pub(crate) server: Option<O>,
}

/// Where `--all` stopped part way; each says what had already been done.
#[derive(Debug)]
#[cfg(all(feature = "plugin-server", feature = "release", target_os = "linux"))]
pub(crate) enum AllStop<E, A> {
    /// The infraternal agent's removal failed; the server was not touched.
    Agent(A),
    /// The infraternal agent (if any) was removed, then the server step failed; running
    /// `uninstall --server` again finishes it.
    Server(Option<A>, E),
}

/// One server step for [`remove_all`]: what it did, or why it stopped.
#[cfg(all(feature = "plugin-server", feature = "release", target_os = "linux"))]
pub(crate) type ServerStep<'a, O, E> = &'a mut dyn FnMut() -> Result<O, E>;

/// The infraternal agent step for [`remove_all`]: its result when the infraternal agent was
/// removed (`Ok`), or when it wasn't (`Err`).
#[cfg(all(feature = "plugin-server", feature = "release", target_os = "linux"))]
pub(crate) type AgentStep<'a, A> = &'a mut dyn FnMut() -> Result<A, A>;

/// The order `--all` removes things in, for any infraternal agent step and server step:
///
/// 1. the infraternal agent step, when one is installed, while the server still runs so its
///    retirement receipt is real; a failure stops here, before the server is touched;
/// 2. the server step, when a server is recorded. With the infraternal agent gone, #1064's
///    keep rule no longer holds the command copy back, so it goes in this one pass.
///
/// The server step still decides on its own what stays (#1064).
#[cfg(all(feature = "plugin-server", feature = "release", target_os = "linux"))]
pub(crate) fn remove_all<O, E, A>(
    agent: Option<AgentStep<'_, A>>,
    server: Option<ServerStep<'_, O, E>>,
) -> Result<AllDone<O, A>, AllStop<E, A>> {
    let agent = match agent {
        Some(step) => Some(step().map_err(AllStop::Agent)?),
        None => None,
    };
    let server = match server.map(|step| step()) {
        Some(Ok(done)) => Some(done),
        Some(Err(error)) => return Err(AllStop::Server(agent, error)),
        None => None,
    };
    Ok(AllDone { agent, server })
}

/// The server half of `uninstall`: `--server` and `--all`, in builds that carry `server init`.
#[cfg(all(feature = "plugin-server", feature = "release", target_os = "linux"))]
mod server {
    use super::{AgentStep, AllDone, AllStop, ServerStep, Value, emit, json, remove_all};
    use crate::cli::output::{CommandResult, CommandState, Exit};
    use crate::install::{InstallError, uninstall as record};
    use std::io::IsTerminal as _;
    use std::process::ExitCode;

    /// Whether init's record file is there. Anyone may look; only root may read it.
    pub(super) fn recorded() -> bool {
        std::fs::symlink_metadata(record::system_base().join(record::RECORD_NAME)).is_ok()
    }

    /// Whether this run only reviews: a dry run, or no `--yes` and no one at a terminal.
    fn review_only(matches: &clap::ArgMatches, json: bool) -> bool {
        let yes = matches.get_flag("yes");
        matches.get_flag("dry_run") || (!yes && (json || !std::io::stdin().is_terminal()))
    }

    /// Ask at the terminal for the word `Remove`, after showing `review`.
    fn consent(review: &CommandResult<Value>) -> bool {
        crate::cli::output::print(review, false, true);
        let style =
            infraternal_plugin_api::present::OutputStyle::detect(std::io::stderr().is_terminal());
        super::super::confirm(
            &mut std::io::stdin().lock(),
            &mut std::io::stderr().lock(),
            style,
        )
    }

    /// `infraternal uninstall --server [--dry-run] [--yes]` (#1064): remove what a system
    /// `server init` made, as its record names it, and say what was removed and what stays.
    /// It reviews like `--agent`: a dry run, or a run with no `--yes` and no one at a terminal,
    /// only shows what would go; at a terminal it shows that and asks for the word `Remove`.
    pub(super) fn run(matches: &clap::ArgMatches, json: bool) -> ExitCode {
        let review = match record::run(true) {
            Ok(review) => result(&review, true),
            Err(error) => return failure(&error, json),
        };
        if review_only(matches, json) {
            return emit(
                review
                    .with_next_step("Run sudo infraternal uninstall --server --yes to remove it."),
                json,
                Exit::Ok,
            );
        }
        if !matches.get_flag("yes") && !consent(&review) {
            return emit(kept("Kept the server on this device."), json, Exit::Ok);
        }
        match record::run(false) {
            Ok(outcome) => emit(result(&outcome, false), json, Exit::Ok),
            Err(error) => failure(&error, json),
        }
    }

    /// The result after a person pressed Enter instead of typing `Remove`.
    fn kept(message: &str) -> CommandResult<Value> {
        CommandResult::new(
            "uninstall",
            CommandState::Stopped,
            message,
            json!({"dry_run": true, "removed": [], "kept": []}),
        )
    }

    /// The lines one server step prints: one per thing removed (or, in a review, that would
    /// be) and one per thing kept and why.
    fn lines(outcome: &record::Outcome, review: bool) -> Vec<String> {
        let verb = if review { "Would remove" } else { "Removed" };
        outcome
            .removed
            .iter()
            .map(|line| format!("{verb} {line}"))
            .chain(outcome.kept.iter().map(|line| format!("Kept: {line}")))
            .collect()
    }

    /// The JSON one server step reports: `dry_run`, `removed` and `kept`.
    fn data(outcome: &record::Outcome, review: bool) -> Value {
        json!({"dry_run": review, "removed": outcome.removed, "kept": outcome.kept})
    }

    /// The result `--server` prints for `outcome`: its lines, then what uninstall never
    /// removes.
    fn result(outcome: &record::Outcome, review: bool) -> CommandResult<Value> {
        let body = lines(outcome, review)
            .into_iter()
            .chain(std::iter::once(record::left_in_place()))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let message = if review {
            "Nothing was removed. uninstall --server would remove this:"
        } else {
            "Removed what server init made."
        };
        CommandResult::new(
            "uninstall",
            CommandState::Ready,
            message,
            data(outcome, review),
        )
        .with_body(body)
    }

    /// The failure a server step prints for `error`, which already says what changed.
    fn failure(error: &InstallError, json: bool) -> ExitCode {
        crate::report_failure(
            "uninstall",
            "uninstall --server stopped.",
            error.to_string(),
            json,
        )
    }

    /// `infraternal uninstall --all [--keep-state] [--dry-run] [--yes]` (#1126): review the
    /// server's record and the infraternal agent's system install together, ask once, then
    /// remove them in [`remove_all`]'s order.
    pub(super) fn all(matches: &clap::ArgMatches, json: bool) -> ExitCode {
        if !nix::unistd::geteuid().is_root() {
            return emit(
                CommandResult::new(
                    "uninstall",
                    CommandState::Refused,
                    "uninstall --all needs root, since the server step reads init's record, \
                     which only root may read. Nothing was changed.",
                    json!({}),
                )
                .with_next_step("Run sudo infraternal uninstall --all."),
                json,
                Exit::NotAllowed,
            );
        }
        let keep = matches.get_flag("keep_state");
        let server = if recorded() {
            match record::run(true) {
                Ok(review) => Some(review),
                Err(error) => return failure(&error, json),
            }
        } else {
            None
        };
        let plan = match super::super::discover(true, true) {
            Ok(plan) => Some(plan),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return super::super::discovery_error(&error, json),
        };
        if server.is_none() && plan.is_none() {
            return emit(
                CommandResult::new(
                    "uninstall",
                    CommandState::Stopped,
                    "Nothing to uninstall: no server install is recorded and no infraternal \
                     agent is installed on this device.",
                    json!({}),
                ),
                json,
                Exit::Ok,
            );
        }
        let agent_review = plan.as_ref().map(|plan| plan.preview(keep, false));
        let review = all_review(server.as_ref(), agent_review.as_ref());
        if review_only(matches, json) {
            let keep_flag = if keep { " --keep-state" } else { "" };
            return emit(
                review.with_next_step(format!(
                    "Run sudo infraternal uninstall --all{keep_flag} --yes to remove it."
                )),
                json,
                Exit::Ok,
            );
        }
        let identity = match plan.as_ref().map(super::super::Plan::identity).transpose() {
            Ok(identity) => identity,
            Err(error) => return super::super::discovery_error(&error, json),
        };
        if !matches.get_flag("yes") && !consent(&review) {
            return emit(kept("Kept everything on this device."), json, Exit::Ok);
        }
        let mut server_step = || record::run(false);
        let mut agent_step = plan.as_ref().map(|plan| {
            move || {
                // The install removed must be the one reviewed and agreed to.
                if plan.identity().ok() != identity {
                    return Err(Box::new(super::super::discovery_result(
                        &std::io::ErrorKind::PermissionDenied.into(),
                    )));
                }
                let done = Box::new(super::super::execute_result(plan, keep, json));
                if done.1 == Exit::Ok && done.0.state == CommandState::Ready {
                    Ok(done)
                } else {
                    Err(done)
                }
            }
        });
        let server_step: Option<ServerStep<'_, record::Outcome, InstallError>> = if server.is_some()
        {
            Some(&mut server_step)
        } else {
            None
        };
        let agent_step: Option<AgentStep<'_, Box<AgentResult>>> = agent_step
            .as_mut()
            .map(|step| step as &mut dyn FnMut() -> Result<Box<AgentResult>, Box<AgentResult>>);
        let done = remove_all(agent_step, server_step);
        match done {
            Ok(done) => {
                let (result, exit) = all_result(&done);
                emit(result, json, exit)
            }
            Err(stop) => {
                let (result, exit) = all_stopped(stop);
                emit(result, json, exit)
            }
        }
    }

    /// The review `--all` shows, in the order it runs: the infraternal agent's review, then
    /// the server's lines, and a note when the command copy goes only because the infraternal
    /// agent goes first.
    fn all_review(
        server: Option<&record::Outcome>,
        agent: Option<&CommandResult<Value>>,
    ) -> CommandResult<Value> {
        let mut body = Vec::new();
        if let Some(review) = agent {
            body.push("The infraternal agent's system service:".to_owned());
            body.extend(
                review
                    .body
                    .iter()
                    .flat_map(|text| text.lines())
                    .map(|line| format!("  {line}")),
            );
        }
        if let Some(outcome) = server {
            body.push("The server:".to_owned());
            body.extend(
                lines(outcome, true)
                    .into_iter()
                    .map(|line| format!("  {line}")),
            );
            if outcome.command_waits && agent.is_some() {
                body.push(
                    "  The infraternal agent goes first, so the server step removes the command \
                     copy too."
                        .to_owned(),
                );
            }
        }
        CommandResult::new(
            "uninstall",
            CommandState::Ready,
            "Nothing was removed. uninstall --all would remove this:",
            steps(
                true,
                agent.map(|review| review.data.clone()),
                server.map(|outcome| data(outcome, true)),
            ),
        )
        .with_body(body.join("\n") + "\n")
    }

    /// The infraternal agent step's result and exit status. [`remove_all`] carries it boxed:
    /// a `CommandResult` is a few hundred bytes, too large to pass by value as an `Err`.
    type AgentResult = (CommandResult<Value>, Exit);

    /// The body lines and JSON for every step `--all` ran, in the order it ran them.
    fn all_parts(
        agent: Option<&AgentResult>,
        server: Option<&record::Outcome>,
    ) -> (Vec<String>, Value) {
        let mut body = Vec::new();
        if let Some((result, _)) = agent {
            body.push(format!("The infraternal agent: {}", result.message));
            body.extend(
                result
                    .body
                    .iter()
                    .flat_map(|text| text.lines())
                    .map(|line| format!("  {line}")),
            );
        }
        if let Some(outcome) = server {
            body.push("The server:".to_owned());
            body.extend(
                lines(outcome, false)
                    .into_iter()
                    .map(|line| format!("  {line}")),
            );
            body.push(record::left_in_place());
        }
        let facts = steps(
            false,
            agent.map(|(result, _)| result.data.clone()),
            server.map(|outcome| data(outcome, false)),
        );
        (body, facts)
    }

    /// The JSON `--all` reports: `dry_run`, then one key per step that ran (or, in a review,
    /// would run). A step that doesn't run has no key, so a reader tells "not installed" from
    /// "nothing to remove".
    fn steps(dry_run: bool, agent: Option<Value>, server: Option<Value>) -> Value {
        let mut data = json!({"dry_run": dry_run});
        for (key, value) in [("agent", agent), ("server", server)] {
            if let Some(value) = value {
                data[key] = value;
            }
        }
        data
    }

    /// The result of an `--all` that finished every step. The infraternal agent's next step,
    /// if it has one, is carried over.
    fn all_result(
        done: &AllDone<record::Outcome, Box<AgentResult>>,
    ) -> (CommandResult<Value>, Exit) {
        let (body, data) = all_parts(done.agent.as_deref(), done.server.as_ref());
        let message = match (&done.agent, &done.server) {
            (Some(_), Some(_)) => "Removed the infraternal agent and the server from this device.",
            (None, Some(_)) => "Removed what server init made.",
            _ => "Removed the infraternal agent from this device.",
        };
        let next = done
            .agent
            .as_ref()
            .and_then(|agent| agent.0.next_step.clone());
        let mut result = CommandResult::new("uninstall", CommandState::Ready, message, data)
            .with_body(body.join("\n") + "\n");
        if let Some(next) = next {
            result = result.with_next_step(next);
        }
        (result, Exit::Ok)
    }

    /// The result of an `--all` that stopped part way: what was done, then what stopped it.
    fn all_stopped(stop: AllStop<InstallError, Box<AgentResult>>) -> (CommandResult<Value>, Exit) {
        let (agent, details, message, exit) = match stop {
            AllStop::Agent(failed) => {
                let (result, exit) = *failed;
                let details = result
                    .details
                    .clone()
                    .unwrap_or_else(|| result.message.clone());
                (
                    Some((result, exit)),
                    details,
                    "uninstall --all stopped while removing the infraternal agent; the server \
                     was not touched.",
                    exit,
                )
            }
            AllStop::Server(agent, error) => (
                agent.map(|done| *done),
                error.to_string(),
                "uninstall --all stopped at the server step; run sudo infraternal uninstall \
                 --server to finish.",
                Exit::Failed,
            ),
        };
        let (body, data) = all_parts(agent.as_ref(), None);
        let exit = if exit == Exit::Ok { Exit::Failed } else { exit };
        let mut result = CommandResult::new("uninstall", CommandState::Failed, message, data)
            .with_details(details);
        if !body.is_empty() {
            result = result.with_body(body.join("\n") + "\n");
        }
        (result, exit)
    }
}

/// Builds without `server init` (a Mac, or a build without the server or releases): this
/// program never records a server here, so `--server` refuses plainly and changes nothing,
/// and `--all` removes the infraternal agent's system service, the only half there is.
#[cfg(not(all(feature = "plugin-server", feature = "release", target_os = "linux")))]
mod server {
    use super::{Exit, emit, json};
    use crate::cli::output::{CommandResult, CommandState};
    use std::process::ExitCode;

    /// This build never records a server.
    pub(super) const fn recorded() -> bool {
        false
    }

    /// `--server` in a build without `server init`: nothing to remove, nothing changed.
    pub(super) fn run(_matches: &clap::ArgMatches, json: bool) -> ExitCode {
        emit(
            CommandResult::new(
                "uninstall",
                CommandState::Unavailable,
                "This build has no server, so it has no server to uninstall. Nothing was \
                 changed.",
                json!({}),
            )
            .with_next_step("Run infraternal uninstall --agent to remove the infraternal agent."),
            json,
            Exit::NotAllowed,
        )
    }

    /// `--all` in a build without `server init`: the infraternal agent's system service, with
    /// its own review, consent and elevation.
    pub(super) fn all(matches: &clap::ArgMatches, json: bool) -> ExitCode {
        super::super::review_and_remove(matches, json, true)
    }
}

/// The scope choice, the listing and `--all`'s order.
#[cfg(test)]
#[path = "uninstall_scope_tests.rs"]
mod tests;
