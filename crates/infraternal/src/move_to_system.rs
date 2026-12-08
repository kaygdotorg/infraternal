//! `infraternal agent move-to-system`: checks whether this account's infraternal agent user
//! service can move to the system service, and says what the move does (#795).
//!
//! A user service cannot change the network (mesh interface, kernel guard, host firewall), so
//! commands that need those point here. The move must keep the host's identity, enrolment,
//! sessions and data. That cannot be a local file move: the server records each host's mode and
//! the account its infraternal agent runs as, on the host record and in its certificate, and the
//! infraternal agent refuses a certificate issued for another account. The move therefore reuses
//! the server's promotion (D274, D376): an approved elevation, a successor certificate for the
//! root install, a handover, then the root install retires the user service.
//!
//! How the terminal approves that promotion is an owner decision still open on #795. Until it
//! is made, this command runs every local check and shows the plan (`--dry-run`), and a real
//! run says plainly how to get a system install today. The checks are a pure function of
//! [`Facts`], so tests cover every refusal without touching the machine.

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
        Self {
            linux: cfg!(target_os = "linux"),
            root: nix::unistd::Uid::effective().is_root(),
            user_unit: agent(infraternal_status::Scope::User)
                .map(|(unit, _)| (unit.data.clone(), unit.state.clone())),
            system_unit: agent(infraternal_status::Scope::System).is_some(),
        }
    }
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
            message: "This machine already has the infraternal agent system service.",
            next: "Remove one of the two installs: infraternal uninstall, or infraternal uninstall --system.",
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
        "Install the system service, which joins as the same host with a successor certificate.".to_owned(),
        "Hand over: the system service takes the host's link; terminals must be closed first.".to_owned(),
        format!(
            "Retire the user service and its files ({} and {}).",
            shown(data),
            shown(state)
        ),
        "If any step fails, the user service keeps running as it was.".to_owned(),
    ])
}

/// Run the command: refuse with a reason, print the plan for `--dry-run`, or explain how to get
/// a system install today while the terminal approval is not built (#795).
pub(crate) fn run(dry_run: bool, json_output: bool) -> ExitCode {
    let command = MOVE_TO_SYSTEM.trim_start_matches("infraternal ");
    match check(&Facts::detect()) {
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
        Ok(_) => emit(
            CommandResult::new(
                command,
                CommandState::Unavailable,
                "Moving from the terminal is not available yet.",
                json!({}),
            )
            .with_details(
                "The move needs an approval step that is not built yet. Nothing was changed.",
            )
            .with_next_step(
                "For a system install now, run infraternal uninstall, then add this machine again with Add host and choose Install as root. It joins as a new host.",
            ),
            json_output,
            Exit::Failed,
        ),
    }
}

/// The command words and the move checks stay as the CLI and its hints expect (#795).
#[cfg(test)]
mod tests {
    use super::{Facts, check};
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
                linux: false,
                root: true,
                user_unit: None,
                system_unit: true
            })
            .contains("Linux")
        );
    }
}
