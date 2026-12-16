//! Checks inherited-fd parser compatibility and dispatch boundaries without invoking untrusted descriptors, #78.

use super::*;

/// Keeps inherited startup flags aligned with the public parser's validation.
#[test]
fn inherited_flags_keep_public_parser_validation_and_values() {
    for flags in [
        vec!["--fd", "3"],
        vec!["--state", "/private/state", "--fd=3"],
        vec!["--fd=2147483647", "--state=/private/state"],
        vec!["--fd=-1"],
    ] {
        let public = crate::cli::command_tree::build(&crate::cli::actions::registry().unwrap())
            .try_get_matches_from(
                ["infraternal", "agent"]
                    .into_iter()
                    .chain(flags.iter().copied()),
            )
            .unwrap();
        let parsed = crate::cli::command_tree::selected(&public);
        let boot = Options {
            fd: parsed
                .matches
                .get_one::<i64>("fd")
                .and_then(|fd| i32::try_from(*fd).ok()),
            state: parsed.matches.get_one::<String>("state").map(PathBuf::from),
            mesh_state: None,
            mesh_server_host: None,
            identity_data: None,
            installation: None,
            relay_fd: None,
            relay_port: None,
            refuse_own_account: false,
            relay_only: false,
        };
        let inherited = Inherited::try_parse_from(
            std::iter::once("infraternal agent").chain(flags.iter().copied()),
        )
        .unwrap();
        assert_eq!(boot.fd, inherited.options.fd);
        assert_eq!(boot.state, inherited.options.state);
        assert_eq!(boot.mesh_state, inherited.options.mesh_state);
    }
    for invalid in [
        vec!["--fd=2147483648"],
        vec!["--fd=wrong"],
        vec!["--fd", "3", "unexpected"],
        vec!["--fd", "3", "--state"],
    ] {
        assert!(
            Inherited::try_parse_from(std::iter::once("infraternal agent").chain(invalid),)
                .is_err()
        );
    }
}

/// Lets the server select only the embedded mesh files while sessions keep their runtime state.
#[test]
fn inherited_agent_accepts_a_mesh_only_state_override() {
    let parsed = Inherited::try_parse_from([
        "infraternal agent",
        "--fd=3",
        "--mesh-state=/var/lib/infraternal/mesh",
        "--mesh-server-host=test.ssh.example.test",
    ])
    .expect("parse the internal Mesh state override");
    assert_eq!(parsed.options.state, None);
    assert_eq!(
        parsed.options.mesh_server_host.as_deref(),
        Some("test.ssh.example.test")
    );
    assert_eq!(
        parsed.options.mesh_state,
        Some(PathBuf::from("/var/lib/infraternal/mesh"))
    );
    assert!(Inherited::try_parse_from(["infraternal agent", "--fd=3", "--mesh-state",]).is_err());
    assert!(
        Inherited::try_parse_from([
            "infraternal agent",
            "--mesh-server-host=test.ssh.example.test"
        ])
        .is_err()
    );
}

/// The server host's identity folder and installation ID come together, only on the
/// inherited-fd start (U5, #801, D436).
#[test]
fn inherited_agent_takes_the_server_hosts_identity_folder_and_id() {
    let parsed = Inherited::try_parse_from([
        "infraternal agent",
        "--fd=3",
        "--identity-data=/var/lib/infraternal/server/host",
        "--installation=01234567-89ab-4def-8123-456789abcdef",
    ])
    .expect("parse the server host identity");
    assert_eq!(
        parsed.options.identity_data,
        Some(PathBuf::from("/var/lib/infraternal/server/host"))
    );
    assert_eq!(
        parsed.options.installation,
        Some(uuid::Uuid::from_u128(
            0x0123_4567_89ab_4def_8123_4567_89ab_cdef
        ))
    );
    for invalid in [
        vec!["--fd=3", "--identity-data=/host"],
        vec![
            "--fd=3",
            "--installation=01234567-89ab-4def-8123-456789abcdef",
        ],
        vec![
            "--identity-data=/host",
            "--installation=01234567-89ab-4def-8123-456789abcdef",
        ],
        vec![
            "--fd=3",
            "--identity-data=/host",
            "--installation=not-an-id",
        ],
    ] {
        assert!(
            Inherited::try_parse_from(std::iter::once("infraternal agent").chain(invalid)).is_err()
        );
    }
}

#[test]
fn dispatch_keeps_public_help_operator_modes_and_foreign_commands() {
    for args in [
        vec!["infraternal", "agent", "--fd", "3"],
        vec!["infraternal", "agent", "--fd=3", "--state=/private"],
    ] {
        assert!(requested(
            &args.into_iter().map(OsString::from).collect::<Vec<_>>()
        ));
    }
    for args in [
        vec![
            "infraternal",
            "agent",
            "join",
            "https://example.test/remote/join",
        ],
        vec!["infraternal", "agent", "--fd=3", "--help"],
        vec!["infraternal", "agent", "--fd=3", "--data=/private"],
        vec!["infraternal", "server", "--fd=3"],
        vec!["infraternal", "__shim", "--fd=3"],
    ] {
        assert!(!requested(
            &args.into_iter().map(OsString::from).collect::<Vec<_>>()
        ));
    }
    assert!(Inherited::try_parse_from(["infraternal agent", "--fd=3", "join"]).is_err());
}

/// The server hands the relay's socket only to the inherited-fd child, so `--relay-fd`
/// needs `--fd`, a descriptor number and the relay port it must be bound to (D436, #892 plan
/// r8, #801 L1 d).
#[test]
fn inherited_agent_accepts_a_relay_fd_only_with_fd_and_port() {
    let parsed = Inherited::try_parse_from([
        "infraternal agent",
        "--fd=3",
        "--relay-fd=9",
        "--relay-port=3479",
    ])
    .expect("parse the relay socket");
    assert_eq!(parsed.options.relay_fd, Some(9));
    assert_eq!(parsed.options.relay_port, Some(3479));
    let plain = Inherited::try_parse_from(["infraternal agent", "--fd=3"]).unwrap();
    assert_eq!(
        (plain.options.relay_fd, plain.options.relay_port),
        (None, None)
    );
    for refused in [
        &["infraternal agent", "--relay-fd=9", "--relay-port=3479"][..],
        &["infraternal agent", "--fd=3", "--relay-fd=9"],
        &["infraternal agent", "--fd=3", "--relay-port=3479"],
        &[
            "infraternal agent",
            "--fd=3",
            "--relay-fd=x",
            "--relay-port=3479",
        ],
        &[
            "infraternal agent",
            "--fd=3",
            "--relay-fd=9",
            "--relay-port=70000",
        ],
    ] {
        assert!(Inherited::try_parse_from(refused).is_err(), "{refused:?}");
    }
}

/// Only the server's inherited-fd child can be told to refuse its own account's shells.
#[test]
fn inherited_agent_accepts_refuse_own_account_only_with_fd() {
    let parsed = Inherited::try_parse_from(["infraternal agent", "--fd=3", "--refuse-own-account"])
        .expect("parse the own-account switch");
    assert!(parsed.options.refuse_own_account);
    assert!(
        !Inherited::try_parse_from(["infraternal agent", "--fd=3"])
            .unwrap()
            .options
            .refuse_own_account
    );
    assert!(Inherited::try_parse_from(["infraternal agent", "--refuse-own-account"]).is_err());
}

/// The relay-only switch is off unless the server passes it, and only on the inherited-fd
/// start-up: the mesh proofs start their simulated devices with `--fd` alone and need full mesh
/// nodes (#1116).
#[test]
fn inherited_agent_is_relay_only_only_when_the_server_asks() {
    let parsed = Inherited::try_parse_from(["infraternal agent", "--fd=3", "--relay-only"])
        .expect("parse the relay-only switch");
    assert!(parsed.options.relay_only);
    assert!(
        !Inherited::try_parse_from(["infraternal agent", "--fd=3"])
            .unwrap()
            .options
            .relay_only
    );
    assert!(Inherited::try_parse_from(["infraternal agent", "--relay-only"]).is_err());
}
