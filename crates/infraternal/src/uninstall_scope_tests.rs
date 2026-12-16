//! `uninstall`'s scope (#1126): one scope runs, none lists and exits non-zero, a mix is refused,
//! the listing names the exact command for each install found, and `--all` removes the server
//! first, the infraternal agent next, and the command copy last.

use super::*;

/// The choice `infraternal uninstall <args>` parses to, through the real command tree.
fn choice_for(args: &[&str]) -> Choice {
    let registry = crate::cli::actions::registry().unwrap();
    let tree = crate::cli::command_tree::build(&registry);
    let matches = tree
        .try_get_matches_from(["infraternal", "uninstall"].iter().chain(args))
        .unwrap();
    choose(crate::cli::command_tree::selected(&matches).matches)
}

/// Exactly one scope runs; none lists; two or three are refused, and the infraternal agent's
/// own choices don't go with `--server` (nor `--system` with `--all`).
#[test]
fn one_scope_runs_none_lists_and_a_mix_is_refused() {
    assert_eq!(choice_for(&[]), Choice::List);
    assert_eq!(choice_for(&["--dry-run"]), Choice::List);
    assert_eq!(choice_for(&["--agent"]), Choice::Run(Scope::Agent));
    assert_eq!(
        choice_for(&["--agent", "--system", "--keep-state"]),
        Choice::Run(Scope::Agent)
    );
    assert_eq!(choice_for(&["--server"]), Choice::Run(Scope::Server));
    assert_eq!(choice_for(&["--all"]), Choice::Run(Scope::All));
    assert_eq!(
        choice_for(&["--all", "--keep-state"]),
        Choice::Run(Scope::All)
    );
    for mix in [
        &["--agent", "--server"][..],
        &["--agent", "--all"],
        &["--server", "--all"],
        &["--agent", "--server", "--all"],
    ] {
        assert!(
            matches!(choice_for(mix), Choice::Refuse(ref why) if why.contains("one of")),
            "{mix:?}"
        );
    }
    for agent_only in [&["--server", "--system"][..], &["--server", "--keep-state"]] {
        assert!(
            matches!(choice_for(agent_only), Choice::Refuse(ref why) if why.contains("--server")),
            "{agent_only:?}"
        );
    }
    assert!(matches!(
        choice_for(&["--all", "--system"]),
        Choice::Refuse(ref why) if why.contains("--all")
    ));
}

/// The global `--server <ORIGIN>` and `uninstall --server` never meet: the tree builds (clap's
/// debug checks refuse two `--server`s in one command), `uninstall --help` shows the flag, and
/// an address given at the root before `uninstall` is refused, never taken as the scope.
#[test]
fn the_server_scope_and_the_global_server_address_stay_apart() {
    let registry = crate::cli::actions::registry().unwrap();
    let tree = crate::cli::command_tree::build(&registry);
    tree.clone().debug_assert();
    let root = tree
        .clone()
        .try_get_matches_from([
            "infraternal",
            "--server",
            "https://mesh.example.org",
            "uninstall",
        ])
        .unwrap();
    assert!(matches!(
        choose(crate::cli::command_tree::selected(&root).matches),
        Choice::Refuse(ref why) if why.contains("no --server address")
    ));
    // The scope flag takes no value: an address after it is not a scope.
    assert!(
        tree.clone()
            .try_get_matches_from([
                "infraternal",
                "uninstall",
                "--server",
                "https://mesh.example.org"
            ])
            .is_err()
    );
    let mut built = tree;
    built.build();
    let mut uninstall = built.find_subcommand("uninstall").unwrap().clone();
    let help = uninstall.render_long_help().to_string();
    assert!(!help.contains("signed-in server"), "{help}");
    assert!(help.contains("--server"), "{help}");
    assert!(
        help.contains("Remove what server init --system made"),
        "{help}"
    );
}

/// The commands a listing names, from its JSON.
fn commands(result: &CommandResult<Value>) -> Vec<String> {
    serde_json::from_value(result.data["commands"].clone()).unwrap()
}

/// With no scope nothing is removed and the exit is the usage status, never success, whatever
/// is installed: a script that forgot the scope can't read it as done.
#[test]
fn the_listing_changes_nothing_and_exits_non_zero() {
    for installed in [
        Installed::default(),
        Installed {
            server: Found {
                system: true,
                user: true,
            },
            agent: Found {
                system: true,
                user: true,
            },
        },
    ] {
        let (result, exit) = listing(installed);
        assert_eq!(exit, Exit::Usage, "{installed:?}");
        assert_eq!(result.state, CommandState::Stopped);
        assert!(result.message.starts_with("Nothing was removed"));
    }
    let (empty, _) = listing(Installed::default());
    assert_eq!(commands(&empty), [] as [String; 0]);
    assert!(empty.message.contains("found nothing"));
}

/// The listing names each install found with its exact command, and `--all` only when both
/// the server and the infraternal agent's system service are there.
#[test]
fn the_listing_names_the_exact_command_for_each_install() {
    let both_found = Found {
        system: true,
        user: true,
    };
    let system_found = Found {
        system: true,
        user: false,
    };
    let user_found = Found {
        system: false,
        user: true,
    };
    let server = Installed {
        server: system_found,
        ..Installed::default()
    };
    assert_eq!(
        commands(&listing(server).0),
        ["sudo infraternal uninstall --server"]
    );
    let agent = Installed {
        agent: both_found,
        ..Installed::default()
    };
    assert_eq!(
        commands(&listing(agent).0),
        [
            "infraternal uninstall --agent --system",
            "infraternal uninstall --agent"
        ]
    );
    let both = Installed {
        server: system_found,
        agent: system_found,
    };
    let (result, _) = listing(both);
    assert_eq!(
        commands(&result),
        [
            "sudo infraternal uninstall --server",
            "infraternal uninstall --agent --system",
            "sudo infraternal uninstall --all"
        ]
    );
    let body = result.body.unwrap();
    assert!(body.contains(
        "The server, as server init --system recorded it: sudo infraternal uninstall --server"
    ));
    assert_eq!(result.data["installed"]["server"], true);
    assert_eq!(result.data["installed"]["agent_system"], true);
    // A server beside only this account's own infraternal agent gets no --all: --all removes
    // the system service.
    let user_agent = Installed {
        server: system_found,
        agent: user_found,
    };
    assert!(
        !commands(&listing(user_agent).0)
            .iter()
            .any(|command| command.contains("--all"))
    );
}

/// A per-user server is named, with why `--server` doesn't remove it, and no command (#1123).
#[test]
fn a_per_user_server_is_named_without_a_command() {
    let (result, _) = listing(Installed {
        server: Found {
            system: false,
            user: true,
        },
        ..Installed::default()
    });
    assert_eq!(commands(&result), [] as [String; 0]);
    let body = result.body.unwrap();
    assert!(body.contains("per-user server"), "{body}");
    assert!(body.contains("doesn't remove this one"), "{body}");
    assert_eq!(result.data["installed"]["user_server"], true);
}

/// `--all`'s order, with stand-in steps that log what ran.
#[cfg(all(feature = "plugin-server", feature = "release", target_os = "linux"))]
mod order {
    use super::super::{AgentStep, AllDone, AllStop, ServerStep, remove_all};
    use std::cell::RefCell;

    /// What [`run`] returns: [`remove_all`]'s result, and the steps in the order they ran.
    type Ran = (
        Result<AllDone<&'static str, &'static str>, AllStop<&'static str, &'static str>>,
        Vec<&'static str>,
    );

    /// Run [`remove_all`] with an infraternal agent step answering `agent` and a server step
    /// answering `server` (each when given); returns the result and the log of steps.
    fn run(
        agent: Option<Result<&'static str, &'static str>>,
        server: Option<Result<&'static str, &'static str>>,
    ) -> Ran {
        let log = RefCell::new(Vec::new());
        let mut agent_step = || {
            log.borrow_mut().push("agent");
            agent.unwrap()
        };
        let mut server_step = || {
            log.borrow_mut().push("server");
            server.unwrap()
        };
        let agent_step: Option<AgentStep<'_, &'static str>> = if agent.is_some() {
            Some(&mut agent_step)
        } else {
            None
        };
        let server_step: Option<ServerStep<'_, &'static str, &'static str>> = if server.is_some() {
            Some(&mut server_step)
        } else {
            None
        };
        let result = remove_all(agent_step, server_step);
        (result, log.into_inner())
    }

    /// The infraternal agent goes first, while the server still runs, then the server step,
    /// once each.
    #[test]
    fn all_removes_the_infraternal_agent_then_the_server() {
        let (result, log) = run(Some(Ok("agent removed")), Some(Ok("server removed")));
        assert_eq!(log, ["agent", "server"]);
        let done = result.unwrap();
        assert_eq!(done.agent, Some("agent removed"));
        assert_eq!(done.server, Some("server removed"));
    }

    /// A failed infraternal agent removal stops before the server is touched.
    #[test]
    fn a_failed_infraternal_agent_step_leaves_the_server_alone() {
        let (result, log) = run(Some(Err("agent failed")), Some(Ok("server removed")));
        assert_eq!(log, ["agent"]);
        assert!(matches!(result, Err(AllStop::Agent("agent failed"))));
    }

    /// A failed server step is reported with the infraternal agent's removal already done.
    #[test]
    fn a_failed_server_step_says_the_infraternal_agent_was_removed() {
        let (result, log) = run(Some(Ok("agent removed")), Some(Err("record refused")));
        assert_eq!(log, ["agent", "server"]);
        assert!(matches!(
            result,
            Err(AllStop::Server(Some("agent removed"), "record refused"))
        ));
    }

    /// With no server recorded only the infraternal agent goes; with no infraternal agent only
    /// the server step runs.
    #[test]
    fn a_missing_half_runs_only_the_other() {
        let (result, log) = run(Some(Ok("agent removed")), None);
        assert_eq!(log, ["agent"]);
        let done = result.unwrap();
        assert_eq!(done.agent, Some("agent removed"));
        assert_eq!(done.server, None);

        let (result, log) = run(None, Some(Ok("server removed")));
        assert_eq!(log, ["server"]);
        let done = result.unwrap();
        assert_eq!(done.agent, None);
        assert_eq!(done.server, Some("server removed"));
    }
}
