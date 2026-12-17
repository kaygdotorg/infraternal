//! `infraternal agent move-to-system`: moves this account's infraternal agent from a user
//! service to the system service, keeping the host (#795).
//!
//! A user service cannot change the network (mesh interface, kernel guard, host firewall), so
//! commands that need those point here. The move must keep the host's identity, enrolment and
//! data. That cannot be a local file move: the server records each host's mode and the account
//! its infraternal agent runs as, on the host record and in its certificate, and the infraternal
//! agent refuses a certificate issued for another account. The move therefore drives the
//! server's own promotion (D274, D376), as kayg chose on #795 ("CLI drives promotion"):
//!
//! 1. The local checks ([`check`], a pure function of [`Facts`]); `--dry-run` stops here.
//! 2. The CLI asks the server with this device's `hosts:write` key and shows the exact approval
//!    link, its short code and a QR code. The owner approves with a passkey.
//! 3. The approval begins the promotion. The receipt carries the attempt and its one-use seal
//!    key. The CLI reads the password for sudo, doas or su from the terminal without echo, seals
//!    it to that key (`privilege_seal::seal`) and sends only the sealed bytes. The password is
//!    never in argv, the environment, a file or a log, and the server cannot read it.
//! 4. The server's driver installs the system service with a successor certificate for the same
//!    host, hands the link over and retires the user service. It rolls back at every step; the
//!    CLI follows its status and reports the handover or the rollback.
//!
//! Open terminals are refused before anything starts (the system service cannot adopt them yet,
//! J415 R6). The user service's session directory is not moved: the command says so and where it
//! is, instead of leaving it behind silently.

use crate::cli::output::{CommandResult, CommandState, Exit, emit};
use infraternal_plugin_api::install_scope::MOVE_TO_SYSTEM;
use serde_json::json;
use std::{path::PathBuf, process::ExitCode};

/// What this command needs to know about the machine; read once by [`Facts::detect`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Facts {
    /// The move is built for Linux user services; macOS runs user mode by design (D203 C2).
    pub linux: bool,
    /// Root has no user service of its own to move.
    pub root: bool,
    /// This account's infraternal agent user unit, with its `--data` and `--state` directories.
    pub user_unit: Option<(Option<PathBuf>, Option<PathBuf>)>,
    /// A system infraternal agent unit is already installed on this machine.
    pub system_unit: bool,
    /// Whether this is NixOS, and if so whether its configuration has the infraternal NixOS
    /// module (#795).
    pub nixos: Nixos,
}

/// Where a system service would come from on this host's distribution (#795).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Nixos {
    /// Not NixOS: the move writes the system unit itself.
    #[default]
    No,
    /// NixOS (`/etc/NIXOS`) whose configuration doesn't declare the module's unit yet. The
    /// system service can only come from the module, never from a unit file the move writes.
    WithoutModule,
    /// NixOS whose configuration declares the module's agent unit (its first line is the
    /// module's marker), so the move only fills /var/lib/infraternal and starts it.
    WithModule,
}

impl Facts {
    /// Read the facts from the running machine through the shared unit discovery.
    fn detect() -> Self {
        let status =
            infraternal_status::probe(&infraternal_status::Roots::detect(), &[], &|_, _| {
                infraternal_status::Activity::Unknown
            });
        let agent = |scope| {
            status.units.iter().find(|(unit, _)| {
                unit.scope == scope && unit.kind == infraternal_status::Kind::Agent
            })
        };
        let nixos = if !std::path::Path::new("/etc/NIXOS").exists() {
            Nixos::No
        } else if module_units_declared(std::path::Path::new("/etc/systemd/system")) {
            Nixos::WithModule
        } else {
            Nixos::WithoutModule
        };
        // The module's unit is there from the rebuild on, but until a move fills
        // /var/lib/infraternal it waits: that is not a system service yet.
        let waiting_module = nixos == Nixos::WithModule
            && !std::path::Path::new("/var/lib/infraternal/bin/current").exists();
        Self {
            linux: cfg!(target_os = "linux"),
            root: nix::unistd::Uid::effective().is_root(),
            user_unit: agent(infraternal_status::Scope::User)
                .map(|(unit, _)| (unit.data.clone(), unit.state.clone())),
            system_unit: agent(infraternal_status::Scope::System).is_some() && !waiting_module,
            nixos,
        }
    }
}

/// Whether the configuration declares both units of the infraternal NixOS module in `units`
/// (the system unit directory): the agent's service and the boot-time undo that a cut-off
/// move relies on. Each must be a regular file (following the link into the store) whose
/// first line is the module's marker. Checking the undo unit here refuses an edited or
/// partial module in the dry run, before the passkey and password prompts; the root
/// install and the relay guard check the links into `/nix/store` again before relying on
/// them.
fn module_units_declared(units: &std::path::Path) -> bool {
    use std::io::{BufRead as _, Read as _};
    [
        "infraternal-agent.service",
        "infraternal-agent-undo.service",
    ]
    .iter()
    .all(|name| {
        let path = units.join(name);
        if !std::fs::metadata(&path).is_ok_and(|meta| meta.is_file()) {
            return false;
        }
        let Ok(file) = std::fs::File::open(&path) else {
            return false;
        };
        let mut first = String::new();
        std::io::BufReader::new(file.take(256))
            .read_line(&mut first)
            .is_ok_and(|_| {
                first.trim_end() == infraternal_plugin_api::install_scope::NIXOS_MODULE_MARKER
            })
    })
}

/// Why the move cannot start here, with the one next step that helps.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Refusal {
    /// What is wrong, in one sentence.
    pub message: &'static str,
    /// The one thing to do about it.
    pub next: &'static str,
}

/// Check the facts and return the move's plan, or the first reason it cannot start.
///
/// The order matters: each check names the most basic problem first, so the next step it
/// gives is always the one to take before anything else.
pub(crate) fn check(facts: &Facts) -> Result<Vec<String>, Refusal> {
    if !facts.linux {
        return Err(Refusal {
            message: "Only a Linux user service can move to the system service.",
            next: "On a Mac the infraternal agent runs as your user by design; nothing needs to move.",
        });
    }
    if facts.root {
        return Err(Refusal {
            message: "Root has no user service to move.",
            next: "Run this command as the account whose infraternal agent user service should move.",
        });
    }
    let Some((data, state)) = &facts.user_unit else {
        return Err(Refusal {
            message: "This account has no infraternal agent user service.",
            next: "infraternal status",
        });
    };
    if facts.system_unit {
        return Err(Refusal {
            message: "This host already has the infraternal agent system service.",
            next: "Remove one of the two installs: infraternal uninstall --agent, or infraternal uninstall --agent --system.",
        });
    }
    if facts.nixos == Nixos::WithoutModule {
        return Err(Refusal {
            message: "On NixOS the system service comes from the infraternal NixOS module, and this host's configuration does not have it yet.",
            next: "Run infraternal agent nixos-module | sudo tee /etc/nixos/infraternal-agent.nix, add imports = [ ./infraternal-agent.nix ]; to your configuration, run sudo nixos-rebuild switch, then run this command again.",
        });
    }
    let shown = |path: &Option<PathBuf>| {
        path.as_ref().map_or_else(
            || "its default directory".to_owned(),
            |path| path.display().to_string(),
        )
    };
    Ok(vec![
        "Approve the move on your server with your passkey.".to_owned(),
        "Type the password for sudo, doas or su; it is sealed to this host, and the server cannot read it.".to_owned(),
        if facts.nixos == Nixos::WithModule {
            "Install the infraternal agent into /var/lib/infraternal and start the system service your NixOS configuration declares; it joins as the same host with a successor certificate.".to_owned()
        } else {
            "Install the system service, which joins as the same host with a successor certificate.".to_owned()
        },
        "Hand over: the system service takes the host's link; terminals must be closed first.".to_owned(),
        format!("Retire the user service and its state ({}).", shown(data)),
        format!(
            "Keep the session directory ({}): the system service does not take saved sessions over yet.",
            shown(state)
        ),
        "If any step fails, the user service keeps running as it was.".to_owned(),
    ])
}

/// Run the command: refuse with a reason, print the plan for `--dry-run`, or drive the move.
pub(crate) fn run(dry_run: bool, json_output: bool) -> ExitCode {
    let command = MOVE_TO_SYSTEM.trim_start_matches("infraternal ");
    let facts = Facts::detect();
    match check(&facts) {
        Err(refusal) => emit(
            CommandResult::new(command, CommandState::Refused, refusal.message, json!({}))
                .with_next_step(refusal.next),
            json_output,
            Exit::NotAllowed,
        ),
        Ok(plan) if dry_run => emit(
            CommandResult::new(
                command,
                CommandState::Ready,
                "This user service can move to the system service.",
                json!({ "plan": plan }),
            )
            .with_body(
                plan.iter()
                    .enumerate()
                    .map(|(step, text)| format!("{}. {text}", step + 1))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            json_output,
            Exit::Ok,
        ),
        Ok(_) => {
            let ended = drive::run(&facts, json_output);
            let state = if ended.exit == Exit::Ok {
                CommandState::Ready
            } else {
                CommandState::Failed
            };
            let mut result = CommandResult::new(command, state, ended.message, ended.data)
                .with_next_step(ended.next);
            if let Some(details) = ended.details {
                result = result.with_details(details);
            }
            emit(result, json_output, ended.exit)
        }
    }
}

/// `infraternal agent nixos-module`: print the NixOS module that declares the system
/// service (#795).
///
/// The plain output is the module file and nothing else, so the person can save it with
/// `| sudo tee /etc/nixos/infraternal-agent.nix`. With `--json` the module and the import line
/// travel in the usual envelope. It reads nothing and changes nothing; writing under
/// `/etc/nixos` and editing the configuration stay with the person.
pub(crate) fn print_nixos_module(json_output: bool) -> ExitCode {
    use infraternal_plugin_api::install_scope::{
        NIXOS_MODULE, NIXOS_MODULE_COMMAND, NIXOS_MODULE_IMPORT,
    };
    use std::io::Write as _;
    if json_output {
        return emit(
            CommandResult::new(
                NIXOS_MODULE_COMMAND.trim_start_matches("infraternal "),
                CommandState::Ready,
                "The NixOS module for the infraternal agent system service.",
                json!({ "module": NIXOS_MODULE, "import": NIXOS_MODULE_IMPORT }),
            ),
            true,
            Exit::Ok,
        );
    }
    let mut out = std::io::stdout().lock();
    if out
        .write_all(NIXOS_MODULE.as_bytes())
        .and_then(|()| out.flush())
        .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// How a move ended, for the shared output envelope.
pub(crate) struct Ended {
    /// What happened, in one sentence.
    pub message: String,
    /// More about it, such as the kept session directory.
    pub details: Option<String>,
    /// The one next step.
    pub next: String,
    /// Machine-readable facts: the attempt, the last step.
    pub data: serde_json::Value,
    /// The exit status.
    pub exit: Exit,
}

impl Ended {
    /// An ending with no details and no data.
    fn plain(message: impl Into<String>, next: impl Into<String>, exit: Exit) -> Self {
        Self {
            message: message.into(),
            details: None,
            next: next.into(),
            data: json!({}),
            exit,
        }
    }
}

/// What the approval receipt asks the terminal to do next.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Begun {
    /// The promotion began: seal the password to `seal_key` (none for passwordless sudo).
    Attempt {
        /// The attempt the seal is bound to.
        attempt: uuid::Uuid,
        /// The way in, as the seal binds it: `sudo`, `doas`, `su` or `sudo-nopasswd`.
        method: String,
        /// The attempt's one-use public key, base64; absent for passwordless sudo.
        seal_key: Option<String>,
    },
    /// The move cannot begin; nothing changed on the host.
    Refused(String, String, Exit),
}

/// Read the promotion's answer from the approval receipt.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn begun(value: &serde_json::Value) -> Begun {
    if let (Some(attempt), Some(method)) = (
        value["attempt"]
            .as_str()
            .and_then(|attempt| uuid::Uuid::parse_str(attempt).ok()),
        value["method"].as_str(),
    ) {
        return Begun::Attempt {
            attempt,
            method: method.to_owned(),
            seal_key: value["sealKey"].as_str().map(str::to_owned),
        };
    }
    let (message, next, exit) = match value["outcome"].as_str() {
        Some("terminals") => (
            match value["open"].as_u64().unwrap_or(1) {
                1 => "Close the open terminal on this host first.".to_owned(),
                open => format!("Close the {open} open terminals on this host first."),
            },
            "The system service cannot take over running terminals yet. Close them, then run this command again.".to_owned(),
            Exit::NotAllowed,
        ),
        Some("locked") => (
            "Two wrong passwords: moving this host is paused for now.".to_owned(),
            format!(
                "Try again in {} minutes.",
                value["retryAfter"].as_u64().unwrap_or(900).div_ceil(60)
            ),
            Exit::NotAllowed,
        ),
        Some("macos") => (
            "A Mac keeps its user service.".to_owned(),
            "Run infraternal up on the Mac for the mesh service.".to_owned(),
            Exit::NotAllowed,
        ),
        Some("busy") => (
            "The server is handling too many moves right now.".to_owned(),
            "Run this command again in a minute.".to_owned(),
            Exit::Unreachable,
        ),
        _ => (
            "The server could not begin the move. Nothing changed on this host.".to_owned(),
            "Check that the infraternal agent is connected with infraternal status, then run this command again.".to_owned(),
            Exit::Unreachable,
        ),
    };
    Begun::Refused(message, next, exit)
}

/// What the promotion's `finish` answered, as an ending when it ended the move.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn finished(value: &serde_json::Value) -> Option<Ended> {
    let (message, next, exit) = match value["outcome"].as_str() {
        Some("started") => return None,
        Some("wrong") => (
            "That password was wrong. Nothing changed on this host.",
            "Run this command again; after two wrong passwords it pauses for a while.",
            Exit::NotAllowed,
        ),
        Some("locked") => (
            "Two wrong passwords: moving this host is paused for now.",
            "Try again later.",
            Exit::NotAllowed,
        ),
        Some("denied") => (
            "This account may not become root this way.",
            "Ask for sudo, doas or the root password on this host, then run this command again.",
            Exit::NotAllowed,
        ),
        Some("offline") => (
            "The infraternal agent went offline before the password reached it.",
            "Check infraternal status, then run this command again.",
            Exit::Unreachable,
        ),
        _ => (
            "Becoming root did not work. Nothing changed on this host.",
            "Check the system's auth log for sudo, doas or su, then run this command again.",
            Exit::Failed,
        ),
    };
    Some(Ended::plain(message, next, exit))
}

/// What the promotion's status says about a `finish` whose answer never came back.
///
/// Once the terminal has sent `finish`, the server becomes root and starts the move even when
/// the connection drops (J569 P2-1). So a lost answer is never "nothing changed": the CLI asks
/// the status route what really happened (#795).
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) enum AfterLost {
    /// The try is still being decided; ask again.
    Pending,
    /// The try ended before root, as [`finished`] would have said.
    Ended(Ended),
    /// Root was reached and the move is still running: follow it.
    Started,
    /// The move already ended ([`Progress::Done`] or [`Progress::RolledBack`]). The server
    /// forgets the hand-off once it reports an end, so this answer is the last one: settle on
    /// it, never ask again.
    Settled(Progress),
}

/// Read one status answer after a lost `finish` answer.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn after_lost(status: &serde_json::Value) -> AfterLost {
    let ended = |outcome: &str| {
        finished(&json!({ "outcome": outcome })).map_or(AfterLost::Started, AfterLost::Ended)
    };
    match status["state"].as_str() {
        None | Some("open" | "elevating") => AfterLost::Pending,
        Some("wrong") => ended("wrong"),
        Some("failed") => ended("failed"),
        // installing, enrolled, handed_over, rolled_back, abandoned: past root.
        Some(_) => match progress(status) {
            Progress::Running(_) => AfterLost::Started,
            ended => AfterLost::Settled(ended),
        },
    }
}

/// The ending of a move the driver rolled back: the user service runs as before.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn rolled_back() -> Ended {
    Ended::plain(
        "The move did not finish, and the user service was put back as it was.",
        "Check infraternal status; the server's activity log for this host says which step failed.",
        Exit::Failed,
    )
}

/// The ending when neither `finish` nor the status route said how the password went.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn finish_unknown() -> Ended {
    Ended::plain(
        "The server did not say how the password went, and the move may still be running.",
        "Check infraternal status in a few minutes before you run this command again.",
        Exit::Partial,
    )
}

/// Where a running promotion is, from its status.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    /// Still going; the step to show.
    Running(String),
    /// The system service runs and the user service is retired.
    Done,
    /// A step failed and the driver put the user service back.
    RolledBack,
}

/// Read one status answer.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn progress(status: &serde_json::Value) -> Progress {
    match (status["state"].as_str(), status["step"].as_str()) {
        (Some("handed_over"), _) | (_, Some("done")) => Progress::Done,
        (Some("rolled_back" | "abandoned" | "failed"), _) | (_, Some("rolled-back")) => {
            Progress::RolledBack
        }
        (_, step) => Progress::Running(step.unwrap_or("starting").to_owned()),
    }
}

/// The plain sentence for a running step.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn step_words(step: &str) -> &'static str {
    match step {
        "elevated" => "Became root.",
        "installing" => "Installing the system service.",
        "starting" => "Starting the system service.",
        "handover" => "Handing the host over to the system service.",
        _ => "Checking this host.",
    }
}

/// The ending of a finished handover, naming the kept session directory.
#[cfg(any(test, all(feature = "release", feature = "ssh")))]
pub(crate) fn handed_over(state: Option<&std::path::Path>) -> Ended {
    let details = state.map(|state| {
        format!(
            "The user service's session directory stays at {}: the system service starts with its own and does not take saved sessions over yet. Remove it once you no longer need it.",
            state.display()
        )
    });
    Ended {
        message: "This host now runs the infraternal agent as the system service.".to_owned(),
        details,
        next: "infraternal status".to_owned(),
        data: json!({ "kept": state }),
        exit: Exit::Ok,
    }
}

/// The network half of the move. Built only with the signed-in client and the terminal prompt.
#[cfg(all(feature = "release", feature = "ssh"))]
mod drive {
    use super::{AfterLost, Begun, Ended, Facts, Progress};
    use crate::cli::{
        api_actions::{Remote, RemoteFailure, print_action_approval, prompt_tty},
        output::Exit,
    };
    use base64::Engine as _;
    use infraternal_plugin_api::authority::Surface;
    use infraternal_plugin_remote::privilege_seal;
    use serde_json::{Value, json};
    use std::time::Duration;

    /// How long the CLI follows a promotion after the password went in.
    const FOLLOW: Duration = Duration::from_mins(15);
    /// How often it asks where the promotion is.
    const POLL: Duration = Duration::from_secs(2);
    /// How long it asks after `finish`'s answer was lost: becoming root is bounded well
    /// inside this on the server.
    const LOST_ANSWER: Duration = Duration::from_mins(3);

    /// Drive the move from the approval link to the handover or the rollback.
    pub(super) fn run(facts: &Facts, json_output: bool) -> Ended {
        let Some((Some(data), state)) = facts.user_unit.clone() else {
            return Ended::plain(
                "This user service has no state directory to read its host from.",
                "infraternal status",
                Exit::Failed,
            );
        };
        let Ok((host, origin)) = crate::remote::enrolled_host(&data) else {
            return Ended::plain(
                "This user service is not joined to a server.",
                "infraternal status",
                Exit::NotAllowed,
            );
        };
        let remote = match Remote::signed_in(origin.as_deref(), Surface::Cli) {
            Ok(remote) => remote,
            Err((message, exit)) => return Ended::plain(message, "infraternal sign-in", exit),
        };
        if let Err(message) = remote.require_scope("hosts:write") {
            return Ended::plain(message, "infraternal sign-in", Exit::NotAllowed);
        }
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return Ended::plain("Could not start.", "Run this command again.", Exit::Failed);
        };
        let ended = runtime.block_on(drive(&remote, host, json_output));
        match ended {
            Ok(()) => super::handed_over(state.as_deref()),
            Err(ended) => ended,
        }
    }

    /// The steps after the local checks; `Ok` only after the handover.
    async fn drive(remote: &Remote, host: uuid::Uuid, json_output: bool) -> Result<(), Ended> {
        let unreachable = || {
            Ended::plain(
                "The server did not answer. Nothing changed on this host.",
                "Run this command again.",
                Exit::Unreachable,
            )
        };
        let event = match remote
            .post("/auth/host-promote-start", &json!({ "host_id": host }))
            .await
        {
            Err(RemoteFailure::Challenge(event)) => event,
            Err(RemoteFailure::Refused(..)) | Ok(_) => {
                return Err(Ended::plain(
                    "The server refused to move this host.",
                    "Check that this device's key belongs to the host's owner (infraternal sign-in).",
                    Exit::NotAllowed,
                ));
            }
            Err(_) => return Err(unreachable()),
        };
        let server = url::Url::parse(&remote.server()).map_err(|_| unreachable())?;
        if print_action_approval(&server, "action-approval", &event).is_none() {
            return Err(Ended::plain(
                "The server returned an approval link for another place.",
                "Check the server address you signed in to.",
                Exit::Failed,
            ));
        }
        let request = event["request_id"].as_str().unwrap_or_default().to_owned();
        let receipt = wait_for_approval(remote, &request).await?;
        let (attempt, method, seal_key) = match super::begun(&receipt) {
            Begun::Attempt {
                attempt,
                method,
                seal_key,
            } => (attempt, method, seal_key),
            Begun::Refused(message, next, exit) => return Err(Ended::plain(message, next, exit)),
        };
        let sealed = match seal_key {
            None => None,
            Some(key) => Some(seal_password(host, attempt, &method, &key, json_output).await?),
        };
        let answer = match remote
            .post(
                "/auth/host-promote-finish",
                &json!({ "token": request, "sealed": sealed }),
            )
            .await
        {
            Ok(answer) => answer,
            // Never sent: the server cannot have used the password.
            Err(RemoteFailure::NotSent) => return Err(unreachable()),
            // Refused before the try: the approval expired or was used, or the key was revoked.
            Err(RemoteFailure::Refused(status, _)) if status.is_client_error() => {
                return Err(Ended::plain(
                    "The server refused the password step, so the password never reached the host. Nothing changed on this host.",
                    "Run this command again; if it is refused again, check this device's key with infraternal sign-in.",
                    Exit::NotAllowed,
                ));
            }
            // Sent, but no answer: the server may have become root and started the move.
            Err(_) => return after_lost_answer(remote, &request, json_output).await,
        };
        if let Some(ended) = super::finished(&answer) {
            return Err(ended);
        }
        follow(remote, &request, json_output).await
    }

    /// `finish` was sent and its answer lost: ask the status route what happened, for a
    /// bounded time, and never claim nothing changed without its word.
    async fn after_lost_answer(
        remote: &Remote,
        request: &str,
        json_output: bool,
    ) -> Result<(), Ended> {
        let end = tokio::time::Instant::now() + LOST_ANSWER;
        while tokio::time::Instant::now() < end {
            match remote
                .post("/auth/host-promote-status", &json!({ "token": request }))
                .await
            {
                Ok(status) => match super::after_lost(&status) {
                    AfterLost::Pending => {}
                    AfterLost::Ended(ended) => return Err(ended),
                    AfterLost::Started => return follow(remote, request, json_output).await,
                    AfterLost::Settled(Progress::Done) => return Ok(()),
                    AfterLost::Settled(_) => return Err(super::rolled_back()),
                },
                // The server forgets a hand-off whose try ended without root, so this most
                // likely means the password was refused. A revoked key, an expired session or
                // a restarted server answer the same, so it is only "probably".
                Err(RemoteFailure::Refused(status, _)) if status.is_client_error() => {
                    return Err(Ended::plain(
                        "The server lost its answer to the password, and the move probably did not start.",
                        "Check infraternal status: if this host still runs as a user service, run this command again.",
                        Exit::Failed,
                    ));
                }
                Err(_) => {}
            }
            // sleep: paces the questions to the status route; there is no push for this.
            tokio::time::sleep(POLL).await;
        }
        Err(super::finish_unknown())
    }

    /// Wait for the owner's approval and return the promotion's answer from the receipt.
    async fn wait_for_approval(remote: &Remote, request: &str) -> Result<Value, Ended> {
        let end = tokio::time::Instant::now() + Duration::from_mins(5);
        loop {
            let receipt = remote
                .post(
                    "/auth/action-approval-result",
                    &json!({ "token": request, "wait": true }),
                )
                .await
                .map_err(|_| {
                    Ended::plain(
                        "The approval was refused or expired. Nothing changed on this host.",
                        "Run this command again.",
                        Exit::NotAllowed,
                    )
                })?;
            match receipt["state"].as_str() {
                Some("done") if receipt["value"].is_object() => return Ok(receipt["value"].clone()),
                Some("pending") if tokio::time::Instant::now() < end => {}
                _ => {
                    return Err(Ended::plain(
                        "The approval was refused or expired. Nothing changed on this host.",
                        "Run this command again.",
                        Exit::NotAllowed,
                    ));
                }
            }
        }
    }

    /// Read the password without echo and seal it to the attempt's one-use key. Only the sealed
    /// bytes leave this function; the typed password is wiped when it drops.
    async fn seal_password(
        host: uuid::Uuid,
        attempt: uuid::Uuid,
        method: &str,
        key: &str,
        json_output: bool,
    ) -> Result<String, Ended> {
        let invalid = || {
            Ended::plain(
                "The server sent a seal key this command cannot use.",
                "Run this command again.",
                Exit::Failed,
            )
        };
        let method = match method {
            "sudo" => privilege_seal::Method::Sudo,
            "doas" => privilege_seal::Method::Doas,
            "su" => privilege_seal::Method::Su,
            _ => return Err(invalid()),
        };
        let key: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(key)
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or_else(invalid)?;
        let prompt = match method {
            privilege_seal::Method::Su => "Root password: ",
            privilege_seal::Method::Doas => "Your password for doas on this host: ",
            privilege_seal::Method::Sudo => "Your password for sudo on this host: ",
        };
        let Some(password) = prompt_tty(prompt, true, json_output).await else {
            return Err(Ended::plain(
                "No password was typed. The approved move was not used.",
                "Run this command in a terminal and type the password when asked.",
                Exit::NotAllowed,
            ));
        };
        let binding = privilege_seal::Binding {
            host: *host.as_bytes(),
            attempt: *attempt.as_bytes(),
            method,
        };
        let sealed =
            privilege_seal::seal(&key, &binding, password.expose()).map_err(|_| invalid())?;
        Ok(base64::engine::general_purpose::STANDARD.encode(sealed))
    }

    /// Follow the promotion until it hands over or rolls back, showing each new step.
    async fn follow(remote: &Remote, request: &str, json_output: bool) -> Result<(), Ended> {
        let end = tokio::time::Instant::now() + FOLLOW;
        let mut shown = String::new();
        while tokio::time::Instant::now() < end {
            if let Ok(status) = remote
                .post("/auth/host-promote-status", &json!({ "token": request }))
                .await
            {
                match super::progress(&status) {
                    Progress::Done => return Ok(()),
                    Progress::RolledBack => return Err(super::rolled_back()),
                    Progress::Running(step) if step != shown => {
                        if !json_output {
                            eprintln!("{}", super::step_words(&step));
                        }
                        shown = step;
                    }
                    Progress::Running(_) => {}
                }
            }
            // sleep: the status route answers at once; this paces the questions, not a result.
            tokio::time::sleep(POLL).await;
        }
        Err(Ended::plain(
            "The move is still running on the server.",
            "Check infraternal status in a few minutes.",
            Exit::Partial,
        ))
    }
}

/// Without the signed-in client this build cannot drive the move.
#[cfg(not(all(feature = "release", feature = "ssh")))]
mod drive {
    use super::{Ended, Facts};
    use crate::cli::output::Exit;

    /// Say that this build cannot move the service.
    pub(super) fn run(_: &Facts, _: bool) -> Ended {
        Ended::plain(
            "This build of infraternal cannot move the service.",
            "Use the release build of infraternal.",
            Exit::Failed,
        )
    }
}

/// The command words and the move checks stay as the CLI and its hints expect (#795).
#[cfg(test)]
mod tests {
    use super::{
        AfterLost, Begun, Ended, Facts, Nixos, Progress, after_lost, begun, check, finish_unknown,
        finished, handed_over, module_units_declared, progress, rolled_back, step_words,
    };
    use crate::cli::output::Exit;
    use serde_json::json;
    use std::path::PathBuf;

    /// A Linux account with a user service and no system service.
    fn movable() -> Facts {
        Facts {
            linux: true,
            root: false,
            user_unit: Some((
                Some(PathBuf::from("/home/a/.local/share/infraternal/state")),
                Some(PathBuf::from("/home/a/.local/share/infraternal/sessions")),
            )),
            system_unit: false,
            nixos: Nixos::No,
        }
    }

    /// The plan names the user service's own directories and ends with the rollback promise.
    #[test]
    fn a_linux_user_service_gets_a_plan() {
        let plan = check(&movable()).expect("movable");
        assert!(
            plan.iter()
                .any(|step| step.contains("/home/a/.local/share/infraternal/sessions"))
        );
        assert!(plan.last().unwrap().contains("keeps running"));
        assert!(
            plan.iter()
                .any(|step| step.starts_with("Keep the session directory"))
        );
    }

    /// Each blocking fact is refused, and the most basic one wins.
    #[test]
    fn every_blocker_is_refused_in_order() {
        let refused = |facts: Facts| check(&facts).unwrap_err().message;
        assert!(
            refused(Facts {
                linux: false,
                ..movable()
            })
            .contains("Linux")
        );
        assert!(
            refused(Facts {
                root: true,
                ..movable()
            })
            .contains("Root")
        );
        assert!(
            refused(Facts {
                user_unit: None,
                ..movable()
            })
            .contains("no infraternal agent user service")
        );
        assert!(
            refused(Facts {
                system_unit: true,
                ..movable()
            })
            .contains("already has")
        );
        assert!(
            refused(Facts {
                nixos: Nixos::WithoutModule,
                ..movable()
            })
            .contains("NixOS module")
        );
        assert!(
            refused(Facts {
                linux: false,
                root: true,
                user_unit: None,
                system_unit: true,
                nixos: Nixos::WithoutModule,
            })
            .contains("Linux")
        );
    }

    /// On NixOS without the module, the next step gives the exact command and import line, so
    /// the person never has to look them up; with the module the move goes ahead and says it
    /// starts the configuration's service instead of writing one (#795).
    #[test]
    fn nixos_needs_the_module_and_names_how_to_get_it() {
        use infraternal_plugin_api::install_scope::{NIXOS_MODULE_COMMAND, NIXOS_MODULE_IMPORT};
        let refusal = check(&Facts {
            nixos: Nixos::WithoutModule,
            ..movable()
        })
        .unwrap_err();
        assert!(
            refusal.next.contains(NIXOS_MODULE_COMMAND),
            "{}",
            refusal.next
        );
        assert!(
            refusal.next.contains(NIXOS_MODULE_IMPORT),
            "{}",
            refusal.next
        );
        assert!(refusal.next.contains("nixos-rebuild switch"));
        let plan = check(&Facts {
            nixos: Nixos::WithModule,
            ..movable()
        })
        .expect("a NixOS host with the module can move");
        assert!(
            plan.iter()
                .any(|step| step.contains("NixOS configuration declares"))
        );
    }

    /// The module counts only when both of its units are there and marked: an agent unit
    /// without the boot-time undo (an edited or partial module) is refused in the dry run.
    #[test]
    fn the_module_needs_both_marked_units() {
        let units =
            std::env::temp_dir().join(format!("infraternal-move-units-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&units);
        std::fs::create_dir_all(&units).unwrap();
        let write = |name: &str, text: &str| std::fs::write(units.join(name), text).unwrap();
        assert!(!module_units_declared(&units));
        write(
            "infraternal-agent.service",
            "# infraternal nixos module\n[Unit]\n",
        );
        assert!(!module_units_declared(&units), "agent unit alone");
        write("infraternal-agent-undo.service", "[Unit]\n");
        assert!(!module_units_declared(&units), "unmarked undo unit");
        write(
            "infraternal-agent-undo.service",
            "# infraternal nixos module\n[Unit]\n",
        );
        assert!(module_units_declared(&units));
        std::fs::remove_file(units.join("infraternal-agent-undo.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", units.join("infraternal-agent-undo.service"))
            .unwrap();
        assert!(!module_units_declared(&units), "masked undo unit");
        std::fs::remove_dir_all(&units).unwrap();
    }

    /// The approval receipt either carries an attempt to seal for, or the reason nothing began.
    #[test]
    fn the_receipt_begins_an_attempt_or_says_why_not() {
        let attempt = uuid::Uuid::from_u128(7);
        assert_eq!(
            begun(&json!({"attempt": attempt.to_string(), "method": "sudo", "sealKey": "AA=="})),
            Begun::Attempt {
                attempt,
                method: "sudo".into(),
                seal_key: Some("AA==".into())
            }
        );
        assert!(matches!(
            begun(
                &json!({"attempt": attempt.to_string(), "method": "sudo-nopasswd", "sealKey": null})
            ),
            Begun::Attempt { seal_key: None, .. }
        ));
        let Begun::Refused(message, next, exit) =
            begun(&json!({"outcome": "terminals", "open": 2}))
        else {
            panic!("terminals must refuse")
        };
        assert!(message.contains("2 open terminals") && next.contains("Close them"));
        let Begun::Refused(message, ..) = begun(&json!({"outcome": "terminals", "open": 1})) else {
            panic!("one terminal must refuse")
        };
        assert_eq!(message, "Close the open terminal on this host first.");
        assert_eq!(exit, Exit::NotAllowed);
        let Begun::Refused(_, next, _) = begun(&json!({"outcome": "locked", "retryAfter": 61}))
        else {
            panic!("locked must refuse")
        };
        assert!(next.contains("2 minutes"));
        assert!(matches!(
            begun(&json!({"outcome": "unavailable"})),
            Begun::Refused(_, _, Exit::Unreachable)
        ));
        assert!(matches!(
            begun(&json!({"attempt": "not-a-uuid", "method": "sudo"})),
            Begun::Refused(..)
        ));
    }

    /// A wrong password ends the move with the user service untouched; `started` goes on.
    #[test]
    fn a_wrong_password_ends_without_changes() {
        assert!(finished(&json!({"outcome": "started"})).is_none());
        let wrong = finished(&json!({"outcome": "wrong"})).expect("wrong ends");
        assert!(wrong.message.contains("Nothing changed"));
        assert_eq!(wrong.exit, Exit::NotAllowed);
        assert_eq!(
            finished(&json!({"outcome": "offline"}))
                .expect("offline ends")
                .exit,
            Exit::Unreachable
        );
        assert_eq!(
            finished(&json!({"outcome": "rootshell"}))
                .expect("unknown ends")
                .exit,
            Exit::Failed
        );
    }

    /// After a lost `finish` answer, only the status decides: a try still being decided waits,
    /// a refused or failed try ends as `finish` would have said, and anything past root is
    /// followed. The fallback never claims nothing changed (#795).
    #[test]
    fn a_lost_finish_answer_asks_the_status() {
        assert!(matches!(
            after_lost(&json!({"state": "elevating"})),
            AfterLost::Pending
        ));
        assert!(matches!(after_lost(&json!({})), AfterLost::Pending));
        let AfterLost::Ended(wrong) = after_lost(&json!({"state": "wrong", "step": "wrong"}))
        else {
            panic!("a recorded wrong password ends the move")
        };
        assert_eq!(wrong.exit, Exit::NotAllowed);
        assert!(wrong.message.contains("password was wrong"));
        assert!(matches!(
            after_lost(&json!({"state": "failed"})),
            AfterLost::Ended(Ended {
                exit: Exit::Failed,
                ..
            })
        ));
        for state in ["installing", "enrolled"] {
            assert!(
                matches!(after_lost(&json!({ "state": state })), AfterLost::Started),
                "{state}"
            );
        }
        // A move that already ended is settled on this answer: the server forgets the
        // hand-off after reporting the end, so following it would only meet refusals.
        assert!(matches!(
            after_lost(&json!({"state": "handed_over", "step": "done"})),
            AfterLost::Settled(Progress::Done)
        ));
        for state in ["rolled_back", "abandoned"] {
            assert!(
                matches!(
                    after_lost(&json!({ "state": state })),
                    AfterLost::Settled(Progress::RolledBack)
                ),
                "{state}"
            );
        }
        assert_eq!(rolled_back().exit, Exit::Failed);
        let unknown = finish_unknown();
        assert!(!unknown.message.contains("Nothing changed"));
        assert_eq!(unknown.exit, Exit::Partial);
    }

    /// Status maps to a running step, the handover or the rollback.
    #[test]
    fn status_reads_handover_and_rollback() {
        assert_eq!(
            progress(&json!({"state": "handed_over", "step": "done"})),
            Progress::Done
        );
        assert_eq!(
            progress(&json!({"state": "rolled_back", "step": "rolled-back"})),
            Progress::RolledBack
        );
        assert_eq!(
            progress(&json!({"state": "abandoned"})),
            Progress::RolledBack
        );
        assert_eq!(
            progress(&json!({"state": "running", "step": "installing"})),
            Progress::Running("installing".into())
        );
        assert_eq!(
            step_words("handover"),
            "Handing the host over to the system service."
        );
    }

    /// The handover names the kept session directory instead of orphaning it silently.
    #[test]
    fn the_handover_names_the_kept_sessions() {
        let ended = handed_over(Some(std::path::Path::new(
            "/home/a/.local/share/infraternal/sessions",
        )));
        assert_eq!(ended.exit, Exit::Ok);
        assert!(
            ended
                .details
                .expect("details")
                .contains("/home/a/.local/share/infraternal/sessions")
        );
        assert!(handed_over(None).details.is_none());
    }
}
