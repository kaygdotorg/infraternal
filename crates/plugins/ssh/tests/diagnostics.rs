//! Checks that authentication/host-key/mesh diagnostics never expose raw remote text.
#![allow(clippy::unwrap_used)]

use infraternal_plugin_ssh::{
    model::{FailureKind, MeshEvidence},
    openssh::classify,
};

/// Both dial paths keep DNS, refused and timed-out connections distinct and private.
#[test]
fn dial_failures_name_the_cause_and_a_next_step() {
    for (line, expected) in [
        (
            "ssh: Could not resolve hostname private-sentinel: Name or service not known",
            "look up the host name",
        ),
        (
            "ssh: connect to host private-sentinel port 22: Connection refused",
            "refused the SSH connection",
        ),
        (
            "ssh: connect to host private-sentinel port 22: Connection timed out",
            "timed out",
        ),
        (
            "infraternal SSH connector: Could not resolve hostname",
            "look up the host name",
        ),
        (
            "infraternal SSH connector: Connection refused",
            "refused the SSH connection",
        ),
        (
            "infraternal SSH connector: Connection timed out",
            "timed out",
        ),
    ] {
        let failure = classify(line.as_bytes(), true, MeshEvidence::default());
        assert_eq!(failure.kind, FailureKind::Unreachable);
        assert!(failure.message.contains(expected), "{failure:?}");
        assert!(!format!("{failure:?}").contains("private-sentinel"));
    }
}

/// A changed key gets specific guidance while an unrecognized key still asks for review.
#[test]
fn host_key_mismatch_remains_a_trust_failure() {
    let changed = classify(
        b"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\nHost key verification failed.\r\n",
        true,
        MeshEvidence::default(),
    );
    let unknown = classify(
        b"Host key verification failed.\n",
        true,
        MeshEvidence::default(),
    );
    assert_eq!(changed.kind, FailureKind::HostKey);
    assert_eq!(unknown.kind, FailureKind::HostKey);
    assert!(changed.message.contains("differs from the trusted key"));
    assert!(unknown.message.contains("needs review"));
}

/// Only fixed method names leave stderr.
#[test]
fn auth_failure_reports_offers_and_attempts() {
    let output = b"debug1: kex.c:kex_exchange_identification():1534 (pid=42): Remote protocol version 2.0, remote software version NetBird-SSH-Server-0.83.2 private-sentinel\r\n\
debug1: sshconnect2.c:input_userauth_failure():601 (pid=42): Authentications that can continue: publickey,password,private-sentinel\r\n\
debug2: sshconnect2.c:userauth():526 (pid=42): we sent a publickey packet, wait for reply\r\n\
sshconnect2.c:userauth():517 (pid=42): user@private-sentinel: Permission denied (publickey,password).\r\n";
    let modern = String::from_utf8_lossy(output).replace("(pid=42)", "(bin=ssh, pid=42)");
    for output in [output.as_slice(), modern.as_bytes()] {
        let failure = classify(output, true, MeshEvidence::default());
        assert_eq!(failure.kind, FailureKind::Auth);
        assert!(
            failure
                .log_tail
                .contains(&"The SSH server offered sign-in with a password.")
        );
        assert!(
            failure
                .log_tail
                .contains(&"Tried signing in with an SSH key.")
        );
        assert!(
            !failure
                .log_tail
                .contains(&"Tried signing in with an SSH password.")
        );
        assert!(!format!("{failure:?}").contains("private-sentinel"));
    }
}

#[test]
fn mesh_policy_requires_both_discovery_facts_and_a_transport_refusal() {
    let peer = MeshEvidence {
        is_peer: true,
        reachable_otherwise: true,
    };
    assert_eq!(
        classify(b"Connection refused", true, peer).kind,
        FailureKind::MeshPolicy
    );
    for mesh in [
        MeshEvidence::default(),
        MeshEvidence {
            is_peer: true,
            reachable_otherwise: false,
        },
        MeshEvidence {
            is_peer: false,
            reachable_otherwise: true,
        },
    ] {
        assert_eq!(
            classify(b"Connection timed out", true, mesh).kind,
            FailureKind::Unreachable
        );
    }
    assert_eq!(
        classify(b"Could not resolve hostname", true, peer).kind,
        FailureKind::Unreachable
    );
    assert_eq!(
        classify(b"Permission denied", true, peer).kind,
        FailureKind::Auth
    );
    assert_eq!(
        classify(b"Host key verification failed", true, peer).kind,
        FailureKind::HostKey
    );
}

/// Text the remote command prints is classified by SSH's own words only, and none of it reaches the failure.
#[test]
fn remote_command_text_is_not_ssh_authority_and_never_enters_logs() {
    let output = b"Permission denied; Host key verification failed; secret-sentinel SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let failure = classify(output, false, MeshEvidence::default());
    assert_eq!(failure.kind, FailureKind::Install);
    assert_eq!(failure.fingerprints.len(), 0);
    assert!(!format!("{failure:?}").contains("secret-sentinel"));
}

#[test]
fn effective_configuration_never_scans_a_proxy_or_invalid_endpoint() {
    use infraternal_plugin_ssh::{model::Destination, openssh::scan_destination};
    let original = Destination::parse("user@alias").unwrap();
    let parsed = scan_destination(
        &original,
        b"hostname 127.0.0.1\nport 2222\nproxycommand none\n",
    )
    .unwrap();
    assert_eq!(parsed.host(), "127.0.0.1");
    assert_eq!(parsed.port(), Some(2222));
    for input in [
        b"hostname 127.0.0.1\nport 2222\nproxyjump peer\n".as_slice(),
        b"hostname 127.0.0.1\nport 2222\nproxycommand ssh peer\n",
        b"hostname 127.0.0.1\nport 2222\nport 22\n",
        b"hostname --option\nport 22\n",
        b"hostname localhost\nport 0\n",
    ] {
        assert!(scan_destination(&original, input).is_none());
    }
}

/// A known-hosts command keeps its syntax but loses the sign-in helpers' environment.
#[test]
fn known_hosts_command_is_retained_without_login_helpers() {
    use infraternal_plugin_ssh::{config::PublicSshConfiguration, model::Destination};
    let original = Destination::parse("user@alias").unwrap();
    let config = PublicSshConfiguration::parse(
        &original,
        b"hostname fixture.invalid\nport 22\nknownhostscommand /public/tool '%h' %n\n",
    )
    .unwrap();
    let mut command = tokio::process::Command::new("ssh");
    config.configure(&mut command);
    assert!(
        command
            .as_std()
            .get_args()
            .any(|argument| { argument == "knownhostscommand=/usr/bin/env -u SSH_AUTH_SOCK -u INFRATERNAL_SSH_ASKPASS_SOCKET -u SSH_ASKPASS -u SSH_ASKPASS_REQUIRE -- /public/tool '%h' alias" })
    );
    // Parsing retains syntax for the native engine; this test never executes it.
    assert!(PublicSshConfiguration::parse(
        &original,
        b"hostname fixture.invalid\nport 22\nknownhostscommand none\nknownhostscommand /public/tool\n",
    ).is_none());
}

/// Keep diagnostic categories stable while never exposing raw host output.
#[test]
fn failure_diagnostics_distinguish_auth_trust_transport_and_channel_without_raw_text() {
    use infraternal_plugin_ssh::model::{Failure, FailureKind};
    assert_eq!(
        Failure::new(FailureKind::Auth, "static").diagnostic_kind(),
        "auth"
    );
    assert_eq!(
        Failure::new(FailureKind::HostKey, "static").diagnostic_kind(),
        "host-key"
    );
    assert_eq!(
        Failure::new(FailureKind::Unreachable, "static").diagnostic_kind(),
        "transport"
    );
    let mut command = Failure::install("static").at_ssh_boundary(true);
    command.exit_status = Some(1);
    let command = command.at_ssh_boundary(true);
    assert_eq!(command.diagnostic_kind(), "setup");
    assert!(
        !command
            .log_tail
            .contains(&"The SSH command did not finish.")
    );
    assert!(!format!("{command:?}").contains("private-sentinel"));
}

/// An engine failure names whether the connection or the channel failed, and carries no remote bytes.
#[test]
fn engine_failures_keep_their_ssh_boundary_without_remote_bytes() {
    for (connection_setup, expected) in [(true, "transport"), (false, "channel")] {
        let failure = classify(
            b"private-engine-sentinel",
            connection_setup,
            MeshEvidence::default(),
        );
        assert_eq!(failure.diagnostic_kind(), expected);
        assert!(!format!("{failure:?}").contains("private-engine-sentinel"));
    }
}

/// Every authenticated script status names the command, never a failed SSH channel.
#[test]
fn script_status_diagnostics_are_honest_for_all_nonzero_codes() {
    use infraternal_plugin_ssh::model::Failure;
    for status in 1..=255 {
        let mut failure = Failure::install("static").at_ssh_boundary(true);
        failure.exit_status = Some(status);
        let failure = failure.at_ssh_boundary(true);
        assert_eq!(failure.diagnostic_kind(), "setup");
        assert!(
            !failure
                .log_tail
                .contains(&"The SSH command did not finish.")
        );
        assert_eq!(failure.exit_status, Some(status));
    }
}
