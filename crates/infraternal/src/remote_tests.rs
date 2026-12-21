//! Verifies bounded operator input, private identity creation and certificate-only renewal publication [63][132][133], #78.

use super::*;
use infraternal_agent::server_leaf_floor::ServerLeafFloor;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT")
            .map_or_else(
                || {
                    PathBuf::from(std::env::var_os("HOME").unwrap())
                        .join(".cache/codex-scratch/remote-agents/identity-tests")
                },
                PathBuf::from,
            )
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        Self(root)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn publication_is_private_and_never_replaces_existing_identity() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    publish(&data, b"public test sentinel").unwrap();
    let path = data.join("identity.json");
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.uid(), nix::unistd::Uid::effective().as_raw());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(&data).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(publish(&data, b"replacement").is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"public test sentinel");
    assert_eq!(std::fs::read_dir(data).unwrap().count(), 1);
}

#[test]
fn preparation_refuses_shared_and_symlinked_data_directories() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    prepare(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(prepare(&data).is_err());
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = directory.0.join("link");
    symlink(&data, &link).unwrap();
    assert!(prepare(&link).is_err());
    assert_eq!(std::fs::read_dir(data).unwrap().count(), 0);
}

/// An invitation that is too long or isn't one is refused before the data
/// directory is created.
#[tokio::test]
async fn oversized_or_invalid_invitation_fails_before_local_state_is_created() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    for input in [vec![0; 8193], b"invalid public fixture".to_vec()] {
        let error = join("https://localhost/remote/join", &data, None, &input)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            JoinRefusalReason::InvitationMismatch.plain_message()
        );
        assert!(!data.exists());
    }
}

/// An infraternal agent only loads an identity from its own private regular file.
#[tokio::test]
async fn local_identity_load_refuses_symlink_and_shared_file() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    prepare(&data).unwrap();
    let target = directory.0.join("public-fixture");
    std::fs::write(&target, b"public fixture").unwrap();
    let path = data.join("identity.json");
    symlink(&target, &path).unwrap();
    assert!(run(&data, None).await.is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"public fixture").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    // A 0644 identity names its fix instead of the generic failure (#554).
    let error = run(&data, None).await.unwrap_err();
    assert_eq!(Failure::of(&error), Some(Failure::SharedFile));
    assert!(public_error(&error).contains("chmod 600"));
}

/// Restart refuses an enrolled certificate whose saved private key no longer matches.
#[tokio::test]
async fn restart_refuses_a_mismatched_enrolled_key_before_connecting() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let state = directory.0.join("runtime");
    let enrolled = self_signed(&PKey::generate_ed25519().unwrap());
    let replacement = PKey::generate_ed25519().unwrap();
    let stored = StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        endpoint: None,
        server_name: "localhost".into(),
        public_origin: "https://localhost:1".into(),
        https_der: Some(B64.encode(enrolled.to_der().unwrap())),
        https_system_roots: false,
        ca_der: B64.encode(enrolled.to_der().unwrap()),
        certificate_der: B64.encode(enrolled.to_der().unwrap()),
        key_der: Zeroizing::new(B64.encode(replacement.private_key_to_pkcs8().unwrap())),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    let document = serialize_identity_document(&stored).unwrap();
    publish(&data, &document).unwrap();

    let error = tokio::time::timeout(
        Duration::from_secs(1),
        Box::pin(run(&data, Some(state.clone()))),
    )
    .await
    .expect("restart should refuse the mismatch without trying to connect")
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        public_error(&error),
        "This host's saved private key does not match its enrollment certificate."
    );
    assert!(!state.exists());
    let identity_unchanged = std::fs::read(data.join("identity.json")).unwrap() == *document;
    assert!(
        identity_unchanged,
        "refusal must leave the saved identity in place"
    );
}

/// Loading an enrollment that names no direct server address leaves this
/// process's Hello text exactly `infraternal agent os=<target>`: such a device
/// moves onto the server's mesh address and gets App Windows there, so its
/// Hello never marks it (#1086). The start stops at a local refusal (a key
/// that does not match), after the enrollment was read.
#[tokio::test]
async fn an_enrollment_without_a_direct_address_leaves_the_hello_plain() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let enrolled = self_signed(&PKey::generate_ed25519().unwrap());
    let replacement = PKey::generate_ed25519().unwrap();
    let stored = StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        endpoint: None,
        server_name: "localhost".into(),
        public_origin: "https://localhost:1".into(),
        https_der: Some(B64.encode(enrolled.to_der().unwrap())),
        https_system_roots: false,
        ca_der: B64.encode(enrolled.to_der().unwrap()),
        certificate_der: B64.encode(enrolled.to_der().unwrap()),
        key_der: Zeroizing::new(B64.encode(replacement.private_key_to_pkcs8().unwrap())),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    publish(&data, &serialize_identity_document(&stored).unwrap()).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), Box::pin(run(&data, None)))
        .await
        .expect("the start refuses the mismatched key without connecting")
        .unwrap_err();
    assert_eq!(
        Failure::of(&error),
        Some(Failure::IdentityMismatch),
        "the start read the enrollment before it stopped"
    );
    assert_eq!(
        infraternal_agent::host_os::client_info(),
        format!("infraternal agent os={}", std::env::consts::OS)
    );
}

/// A join whose uid or mode does not fit this process (including a `device` invitation) is refused before any key exists.
#[tokio::test]
async fn uid_and_privilege_mismatch_fails_before_key_generation() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let uid = nix::unistd::Uid::effective().as_raw();
    let expected = if uid == 0 {
        Mode::Rootful
    } else {
        Mode::Rootless
    };
    let wrong = if uid == 0 {
        Mode::Rootless
    } else {
        Mode::Rootful
    };
    // A `device` invitation is for a phone's own client: this command refuses it whatever uid it names.
    for (execution_uid, mode) in [
        (uid.checked_add(1).unwrap(), expected),
        (uid, wrong),
        (uid, Mode::Device),
        (0, Mode::Device),
    ] {
        let invitation = JoinInvitation {
            host_id: uuid::Uuid::new_v4(),
            mode,
            execution_uid,
            token: "invalid public fixture".into(),
            ca_der: String::new(),
            public_origin: "https://localhost".into(),
            https_der: Some(String::new()),
            https_system_roots: false,
            endpoint: Some("127.0.0.1:0".parse().unwrap()),
            server_name: "localhost".into(),
        };
        let input = serde_json::to_vec(&invitation).unwrap();
        assert!(
            join("https://localhost/remote/join", &data, None, &input)
                .await
                .is_err()
        );
        assert!(!data.exists());
    }
}

/// A join invitation that names neither an HTTPS pin nor system roots is
/// refused before any network use, never pinned to its CA (#1137). The same
/// invitation with its pin gets as far as dialing the unreachable server.
#[tokio::test]
async fn an_invitation_naming_no_https_trust_is_refused_before_dialing() {
    let uid = nix::unistd::Uid::effective().as_raw();
    let ca = self_signed(&PKey::generate_ed25519().unwrap());
    let host = "infraternal-fixture-no-such-host.invalid";
    let invitation = |https_der: Option<String>| {
        serde_json::to_vec(&JoinInvitation {
            host_id: uuid::Uuid::new_v4(),
            mode: if uid == 0 {
                Mode::Rootful
            } else {
                Mode::Rootless
            },
            execution_uid: uid,
            token: "public fixture token".into(),
            ca_der: B64.encode(ca.to_der().unwrap()),
            public_origin: format!("https://{host}"),
            https_der,
            https_system_roots: false,
            endpoint: None,
            server_name: host.into(),
        })
        .unwrap()
    };
    let url = format!("https://{host}/remote/join");
    let mismatch = JoinRefusalReason::InvitationMismatch.plain_message();
    let directory = Directory::new();
    let pinned = join(
        &url,
        &directory.0.join("pinned"),
        None,
        &invitation(Some(B64.encode(ca.to_der().unwrap()))),
    )
    .await
    .unwrap_err();
    assert_ne!(pinned.to_string(), mismatch);
    let neither = join(&url, &directory.0.join("neither"), None, &invitation(None))
        .await
        .unwrap_err();
    assert_eq!(neither.to_string(), mismatch);
}

/// A join invitation without a public origin is refused before any network
/// use, never read as `https://<server name>` (#1137). The same invitation
/// with its origin gets as far as dialing the unreachable server.
#[tokio::test]
async fn an_invitation_without_a_public_origin_is_refused_before_dialing() {
    let uid = nix::unistd::Uid::effective().as_raw();
    let ca = self_signed(&PKey::generate_ed25519().unwrap());
    let host = "infraternal-fixture-no-such-host.invalid";
    let invitation = |public_origin: String| {
        serde_json::to_vec(&JoinInvitation {
            host_id: uuid::Uuid::new_v4(),
            mode: if uid == 0 {
                Mode::Rootful
            } else {
                Mode::Rootless
            },
            execution_uid: uid,
            token: "public fixture token".into(),
            ca_der: B64.encode(ca.to_der().unwrap()),
            public_origin,
            https_der: Some(B64.encode(ca.to_der().unwrap())),
            https_system_roots: false,
            endpoint: None,
            server_name: host.into(),
        })
        .unwrap()
    };
    let url = format!("https://{host}/remote/join");
    let mismatch = JoinRefusalReason::InvitationMismatch.plain_message();
    let directory = Directory::new();
    let with_origin = join(
        &url,
        &directory.0.join("origin"),
        None,
        &invitation(format!("https://{host}")),
    )
    .await
    .unwrap_err();
    assert_ne!(with_origin.to_string(), mismatch);
    let without = join(
        &url,
        &directory.0.join("none"),
        None,
        &invitation(String::new()),
    )
    .await
    .unwrap_err();
    assert_eq!(without.to_string(), mismatch);
}

/// The enrolled-origin reader returns the stored public origin in canonical
/// form, and an identity file without one does not load, so it is never read
/// as `https://<server name>` (#1137, D548).
#[cfg(all(machine_up, target_os = "linux"))]
#[test]
fn the_enrolled_origin_of_an_identity_without_one_is_refused() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let stored = StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        endpoint: None,
        server_name: "server.example.test".into(),
        public_origin: "https://Server.Example.Test:443".into(),
        https_der: None,
        https_system_roots: true,
        ca_der: String::new(),
        certificate_der: String::new(),
        key_der: Zeroizing::new(String::new()),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    publish(&data, &serde_json::to_vec(&stored).unwrap()).unwrap();
    assert_eq!(
        local_enrolled_origin(&data).unwrap().as_deref(),
        Some("https://server.example.test")
    );
    let mut without = serde_json::to_value(&stored).unwrap();
    assert!(
        without
            .as_object_mut()
            .unwrap()
            .remove("public_origin")
            .is_some()
    );
    let other = directory.0.join("other");
    publish(&other, &serde_json::to_vec(&without).unwrap()).unwrap();
    assert!(local_enrolled_origin(&other).is_err());
}

/// A stored identity names its HTTPS trust: a pin, or system roots. One with
/// neither is refused instead of pinning its machine CA (#1137).
#[test]
fn a_stored_identity_naming_no_https_trust_is_refused() {
    let ca = self_signed(&PKey::generate_ed25519().unwrap());
    let der = B64.encode(ca.to_der().unwrap());
    let mut stored = StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        endpoint: None,
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some(der.clone()),
        https_system_roots: false,
        ca_der: der.clone(),
        certificate_der: der,
        key_der: Zeroizing::new(String::new()),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    assert_eq!(
        identity_https_root(&stored)
            .unwrap()
            .unwrap()
            .to_der()
            .unwrap(),
        ca.to_der().unwrap()
    );
    stored.https_der = None;
    stored.https_system_roots = true;
    assert!(identity_https_root(&stored).unwrap().is_none());
    stored.https_system_roots = false;
    assert!(identity_https_root(&stored).is_err());
}

/// Renewal publication replaces only the certificate and keeps the private metadata.
#[test]
fn renewal_publication_replaces_only_certificate_and_preserves_private_metadata() {
    use infraternal_agent::remote_renewal::CertificatePublisher;
    let directory = Directory::new();
    let data = directory.0.join("data");
    let stored = StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        certificate_der: "old public certificate".into(),
        key_der: Zeroizing::new("private fixture sentinel".to_owned()),
        ca_der: "public issuer fixture".into(),
        endpoint: Some("127.0.0.1:7443".parse().unwrap()),
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some("public issuer fixture".into()),
        https_system_roots: false,
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    let mut expected = serde_json::to_value(&stored).unwrap();
    publish(&data, &serde_json::to_vec(&stored).unwrap()).unwrap();
    let key = PKey::generate_ed25519().unwrap();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    let name = openssl::x509::X509NameBuilder::new().unwrap().build();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_serial_number(
            &openssl::bn::BigNum::from_u32(1)
                .unwrap()
                .to_asn1_integer()
                .unwrap(),
        )
        .unwrap();
    certificate
        .set_not_before(&openssl::asn1::Asn1Time::from_unix(1_700_000_000).unwrap())
        .unwrap();
    certificate
        .set_not_after(&openssl::asn1::Asn1Time::from_unix(2_000_000_000).unwrap())
        .unwrap();
    certificate.sign(&key, MessageDigest::null()).unwrap();
    let certificate = certificate.build();
    let publisher = IdentityPublisher { data: data.clone() };
    publisher.publish(&certificate).unwrap();
    let path = data.join("identity.json");
    let current: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    expected["certificate_der"] = B64.encode(certificate.to_der().unwrap()).into();
    assert!(
        current == expected,
        "publication changed private identity metadata"
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 1);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(publisher.publish(&certificate).is_err());
    std::fs::remove_file(&path).unwrap();
    let target = directory.0.join("sentinel");
    std::fs::write(&target, b"unchanged").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, &path).unwrap();
    assert!(publisher.publish(&certificate).is_err());
    assert_eq!(std::fs::read(target).unwrap(), b"unchanged");
}

/// An invitation keeps the D168 name, the public origin and the server's direct QUIC endpoint on the wire.
#[test]
fn public_origin_invitation_preserves_d168_name_and_its_direct_endpoint() {
    let invitation = JoinInvitation {
        host_id: uuid::Uuid::from_u128(1),
        mode: Mode::Rootless,
        execution_uid: 1000,
        public_origin: "https://ssh.kayg.org".into(),
        token: "fixture-token".into(),
        ca_der: "fixture-ca".into(),
        https_der: None,
        https_system_roots: true,
        endpoint: Some("10.69.69.89:7443".parse().unwrap()),
        server_name: "ssh.internal".into(),
    };

    let wire = serde_json::to_value(invitation).unwrap();
    assert_eq!(wire["public_origin"], "https://ssh.kayg.org");
    assert_eq!(wire["server_name"], "ssh.internal");
    // The direct QUIC listener travels too: app-window lanes need it (#146).
    assert_eq!(wire["endpoint"], "10.69.69.89:7443");
}

/// Each preflight failure names its own fix; an unfinished server names device connections.
#[test]
fn preflight_errors_name_https_and_proxy_upgrade_fixes() {
    let unreachable = Failure::Connect.error(io::ErrorKind::NotConnected);
    assert_eq!(
        public_error(&unreachable),
        "The infraternal agent on this host cannot reach the server over HTTPS. Allow outbound TCP 443 to the server's public origin, then try again."
    );
    let upgrade = Failure::Upgrade.error(io::ErrorKind::InvalidData);
    assert_eq!(
        public_error(&upgrade),
        "The infraternal agent on this host reached the server over HTTPS, but the server or proxy did not accept the HTTP/1.1 WebSocket upgrade at /remote/agent. Check that the TLS proxy forwards WebSocket upgrades on this path, then try again."
    );
    let not_ready = Failure::ServerNotReady.error(io::ErrorKind::NotConnected);
    assert_eq!(
        public_error(&not_ready),
        "The server isn't ready to add devices yet. In the browser, finish \"Set up device connections\", then try again."
    );
}

#[test]
fn ssh_installation_can_enroll_before_starting_the_service() {
    let parsed = crate::cli::command_tree::build(&crate::cli::actions::registry().unwrap())
        .try_get_matches_from([
            "infraternal",
            "agent",
            "--data",
            "/private/staged-identity",
            "join",
            "https://localhost/remote/join",
            "--enroll-only",
        ]);
    assert!(
        parsed.is_ok(),
        "SSH installation requires a finite enrollment command"
    );
    let parsed = parsed.unwrap();
    let command = crate::cli::command_tree::selected(&parsed);
    assert_eq!(command.path, ["agent", "join"]);
    assert!(command.matches.get_flag("enroll_only"));
    assert_eq!(
        command.matches.get_one::<String>("data").unwrap(),
        "/private/staged-identity"
    );
}

#[test]
fn ordinary_join_keeps_the_foreground_connection_default() {
    let parsed = crate::cli::command_tree::build(&crate::cli::actions::registry().unwrap())
        .try_get_matches_from([
            "infraternal",
            "agent",
            "join",
            "https://localhost/remote/join",
        ])
        .unwrap();
    let command = crate::cli::command_tree::selected(&parsed);
    assert_eq!(command.path, ["agent", "join"]);
    assert!(!command.matches.get_flag("enroll_only"));
}

/// A resolver that fails is reported as a resolution failure, not a generic refusal.
/// The resolver is injected, so the host's DNS setup cannot change the outcome.
#[tokio::test]
async fn join_dns_failure_reports_resolution_instead_of_generic_refusal() {
    let error = connect_enrollment_with(
        "fixture.invalid",
        443,
        Duration::from_secs(10),
        |_, _| async { Err(io::Error::other("resolver refused")) },
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), DNS_FAILURE);
}

/// A resolver that never answers (an unreachable nameserver) is cut off at its budget and
/// reported as the same resolution failure instead of leaving the join silent.
#[tokio::test]
async fn join_dns_timeout_reports_resolution_failure() {
    let error =
        connect_enrollment_with("fixture.invalid", 443, Duration::from_millis(50), |_, _| {
            std::future::pending()
        })
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), DNS_FAILURE);
}

/// J1495-7: a join connects over the address family that came too late for the lookup.
#[tokio::test]
async fn join_connects_over_the_family_that_came_late() {
    use infraternal_plugin_api::name_lookup::test_names;
    use std::net::{Ipv4Addr, Ipv6Addr};
    let host = "late4.join.names.test";
    let both = [Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()];
    test_names::answer_for(host, &both, Duration::from_millis(400), Duration::ZERO);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stream = connect_enrollment(host, address.port()).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), address);
}

/// Make a long-lived self-signed certificate for tests of saved identity files.
fn self_signed(key: &PKey<openssl::pkey::Private>) -> X509 {
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    let name = openssl::x509::X509NameBuilder::new().unwrap().build();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(key).unwrap();
    certificate
        .set_not_before(&openssl::asn1::Asn1Time::from_unix(1_700_000_000).unwrap())
        .unwrap();
    certificate
        .set_not_after(&openssl::asn1::Asn1Time::from_unix(2_000_000_000).unwrap())
        .unwrap();
    certificate.sign(key, MessageDigest::null()).unwrap();
    certificate.build()
}

/// Starting a manually enrolled Linux host with an explicit runtime directory
/// acquires the ordinary lifetime lock without an SSH installer owner file.
/// The reserved SSH layout keeps its owner and rollback gates.
#[cfg(target_os = "linux")]
#[test]
fn explicit_rootless_runtime_does_not_require_ssh_installation() {
    use infraternal_plugin_remote::runtime_lock;

    let home = Directory::new();
    let uid = nix::unistd::Uid::effective().as_raw();
    let base = home.0.join("manual");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .unwrap();
    let data = base.join("agent");
    let state = base.join("state");
    let identity = bootstrap_identity(uid);
    assert!(
        bootstrap_installation(
            &data,
            Some(&state),
            identity.host_id,
            identity.execution_uid,
            &home.0,
            None
        )
        .unwrap()
        .is_none()
    );
    let _runtime = runtime_lock::acquire(&state).unwrap();
    assert!(state.join(runtime_lock::LOCK).is_file());
    assert!(!base.join(".bootstrap-owner").exists());

    let plan = infraternal_plugin_remote::uninstall::installation(
        &identity.host_id.simple().to_string(),
        &home.0,
        uid,
    );
    assert!(
        bootstrap_installation(
            &plan.data,
            Some(&plan.sessions),
            identity.host_id,
            identity.execution_uid,
            &home.0,
            None
        )
        .unwrap()
        .is_some()
    );
    for (candidate_data, candidate_state) in [
        (&data, Some(plan.sessions.as_path())),
        (&plan.data, Some(state.as_path())),
        (&plan.data, None),
    ] {
        let error = bootstrap_installation(
            candidate_data,
            candidate_state,
            identity.host_id,
            identity.execution_uid,
            &home.0,
            None,
        )
        .err()
        .unwrap();
        assert_eq!(Failure::of(&error), Some(Failure::ManagedPaths));
        assert_eq!(public_error(&error), MANAGED_PATHS);
        assert_eq!(public_recovery(&error), "");
    }
}

/// Minimal enrollment for tests that only classify installation paths.
#[cfg(target_os = "linux")]
fn bootstrap_identity(uid: u32) -> StoredIdentity {
    StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        execution_uid: uid,
        endpoint: None,
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some(String::new()),
        https_system_roots: false,
        ca_der: String::new(),
        certificate_der: String::new(),
        key_der: Zeroizing::new(String::new()),
        identity_rotation: None,
        completed_identity_rotation: None,
    }
}

/// Alias either side of the installed layout and keep both paths subject to the owner guard.
#[cfg(target_os = "linux")]
#[test]
fn installed_runtime_aliases_keep_managed_binding() {
    use std::os::unix::fs::symlink;

    let home = Directory::new();
    let identity = bootstrap_identity(12345);
    let plan = infraternal_plugin_remote::uninstall::installation(
        &identity.host_id.simple().to_string(),
        &home.0,
        identity.execution_uid,
    );
    std::fs::create_dir_all(&plan.data).unwrap();
    std::fs::create_dir_all(&plan.sessions).unwrap();
    let base = plan.data.parent().unwrap();
    let alias = home.0.join("alias");
    symlink(base, &alias).unwrap();
    let via_parent = base.join("state/../sessions");
    for state in [&via_parent, &alias.join("sessions")] {
        assert!(
            bootstrap_installation(
                &alias.join("state"),
                Some(state),
                identity.host_id,
                identity.execution_uid,
                &home.0,
                None
            )
            .unwrap()
            .is_some()
        );
        let wrong_data = home.0.join("elsewhere");
        assert!(matches!(
            Failure::of(
                &bootstrap_installation(
                    &wrong_data,
                    Some(state),
                    identity.host_id,
                    identity.execution_uid,
                    &home.0,
                    None
                )
                .err()
                .unwrap()
            ),
            Some(Failure::ManagedPaths)
        ));
    }
    let error = bootstrap_installation(
        &alias.join("state"),
        None,
        identity.host_id,
        identity.execution_uid,
        &home.0,
        None,
    )
    .err()
    .unwrap();
    assert!(matches!(Failure::of(&error), Some(Failure::ManagedPaths)));
    assert_eq!(public_error(&error), MANAGED_PATHS);
    assert_eq!(public_recovery(&error), "");
}

/// A home reached through a link keeps the installer's spelling, which server
/// removal compares literally. Only a linked share directory is resolved, so
/// the setup guard has a real directory to sit in.
#[cfg(target_os = "linux")]
#[test]
fn installed_runtime_keeps_the_installed_spelling_of_a_linked_home() {
    let root = Directory::new();
    let identity = bootstrap_identity(12345);
    let real = root.0.join("var-home");
    let home = root.0.join("home");
    std::fs::create_dir_all(real.join(".local/share/infraternal/state")).unwrap();
    std::fs::create_dir(real.join(".local/share/infraternal/sessions")).unwrap();
    symlink(&real, &home).unwrap();
    let classify = || {
        let plan = infraternal_plugin_remote::uninstall::installation(
            &identity.host_id.simple().to_string(),
            &home,
            identity.execution_uid,
        );
        let context = bootstrap_installation(
            &plan.data,
            Some(&plan.sessions),
            identity.host_id,
            identity.execution_uid,
            &home,
            None,
        )
        .unwrap()
        .unwrap();
        (context.data, context.sessions, plan)
    };
    let (data, sessions, plan) = classify();
    assert_eq!((data, sessions), (plan.data, plan.sessions));

    let moved = root.0.join("moved-share");
    std::fs::rename(real.join(".local/share"), &moved).unwrap();
    symlink(&moved, real.join(".local/share")).unwrap();
    let moved = std::fs::canonicalize(moved).unwrap();
    let (data, sessions, _) = classify();
    assert_eq!(data, moved.join("infraternal/state"));
    assert_eq!(sessions, moved.join("infraternal/sessions"));
}

/// The directory that yielded the identity controls managed classification even if a path changes.
#[cfg(target_os = "linux")]
#[test]
fn bootstrap_uses_metadata_of_open_identity_directory() {
    let home = Directory::new();
    let identity = bootstrap_identity(12345);
    let plan = infraternal_plugin_remote::uninstall::installation(
        &identity.host_id.simple().to_string(),
        &home.0,
        identity.execution_uid,
    );
    std::fs::create_dir_all(&plan.data).unwrap();
    let pinned = std::fs::metadata(&plan.data).unwrap();
    let separate_data = home.0.join("standalone-data");
    let separate_state = home.0.join("standalone-state");
    std::fs::create_dir(&separate_data).unwrap();
    let error = bootstrap_installation(
        &separate_data,
        Some(&separate_state),
        identity.host_id,
        identity.execution_uid,
        &home.0,
        Some(&pinned),
    )
    .err()
    .unwrap();
    assert_eq!(Failure::of(&error), Some(Failure::ManagedPaths));
}

/// An account the local user database doesn't list is refused with a sentence
/// that says so, not as a path problem. `agent join` and `agent run` both look
/// their account up through this function.
#[cfg(target_os = "linux")]
#[test]
fn account_without_a_local_entry_is_refused_by_name() {
    // Above every range that hosts hand out; the first assertion proves it is free.
    let uid = nix::unistd::Uid::from_raw(4_000_000_017);
    assert!(nix::unistd::User::from_uid(uid).unwrap().is_none());
    let error = account_home(uid).unwrap_err();
    assert_eq!(Failure::of(&error), Some(Failure::NoLocalAccount));
    assert_eq!(public_error(&error), NO_LOCAL_ACCOUNT);
    assert_eq!(public_recovery(&error), NO_LOCAL_ACCOUNT_RECOVERY);
}

/// The account record wins with either a blank or redirected service environment.
#[cfg(target_os = "linux")]
#[test]
fn bootstrap_home_ignores_environment() {
    const CHILD: &str = "INFRATERNAL_J1347_TEST_ACCOUNT_HOME";
    let uid = nix::unistd::Uid::effective();
    if std::env::var_os(CHILD).is_some() {
        let expected = if uid.is_root() {
            PathBuf::from("/")
        } else {
            nix::unistd::User::from_uid(uid).unwrap().unwrap().dir
        };
        assert_eq!(account_home(uid).unwrap(), expected);
        return;
    }
    let prefix = module_path!().split_once("::").unwrap().1;
    let test = format!("{prefix}::bootstrap_home_ignores_environment");
    for home in [None, Some(""), Some("/somewhere-else")] {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", &test])
            .env(CHILD, "1")
            .env_remove("HOME");
        if let Some(home) = home {
            child.env("HOME", home);
        }
        let output = child.output().unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}

/// Aliases of a retired or relocated installation still honor its bootstrap markers.
#[cfg(target_os = "linux")]
#[test]
fn bootstrap_markers_keep_relocated_paths_out_of_standalone_mode() {
    let home = Directory::new();
    let identity = bootstrap_identity(12345);
    let moved_base = home.0.join("old");
    std::fs::create_dir_all(moved_base.join("state")).unwrap();
    std::fs::create_dir_all(moved_base.join("sessions")).unwrap();
    let alias = home.0.join("data-alias");
    symlink(moved_base.join("state"), &alias).unwrap();
    for name in [
        ".bootstrap-owner",
        ".bootstrap-lock",
        ".bootstrap-transaction",
    ] {
        let marker = moved_base.join(name);
        symlink(moved_base.join("missing"), &marker).unwrap();
        for (data, state) in [
            (alias.clone(), home.0.join("standalone")),
            (home.0.join("standalone"), moved_base.join("sessions")),
        ] {
            let error = bootstrap_installation(
                &data,
                Some(&state),
                identity.host_id,
                identity.execution_uid,
                &home.0,
                None,
            )
            .err()
            .unwrap();
            assert_eq!(Failure::of(&error), Some(Failure::ManagedPaths));
        }
        std::fs::remove_file(marker).unwrap();
    }
}

/// A manually joined node keeps its data in `agent`, inside the base an SSH
/// installation also uses (#235). A live, half set up or left behind
/// installation there must not stop it starting; the reserved `state` still
/// refuses. The saved certificate deliberately differs from the key, so a run
/// that passes the layout checks stops there, before any network use.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn manual_node_beside_a_managed_installation_runs_standalone() {
    let home = Directory::new();
    let base = home.0.join("share/infraternal");
    let key = PKey::generate_ed25519().unwrap();
    let other = self_signed(&PKey::generate_ed25519().unwrap());
    let mut stored = bootstrap_identity(nix::unistd::Uid::effective().as_raw());
    stored.endpoint = Some("127.0.0.1:9".parse().unwrap());
    stored.ca_der = B64.encode(other.to_der().unwrap());
    stored.certificate_der.clone_from(&stored.ca_der);
    stored.https_der = Some(stored.ca_der.clone());
    stored.key_der = Zeroizing::new(B64.encode(key.private_key_to_pkcs8().unwrap()));
    let bytes = serde_json::to_vec(&stored).unwrap();
    let manual = base.join("agent");
    let reserved = base.join("state");
    publish(&manual, &bytes).unwrap();
    publish(&reserved, &bytes).unwrap();
    let runtime = home.0.join("runtime");
    for name in [
        ".bootstrap-owner",
        ".bootstrap-lock",
        ".bootstrap-transaction",
    ] {
        let marker = base.join(name);
        std::fs::write(&marker, b"public fixture").unwrap();
        assert!(
            bootstrap_installation(
                &manual,
                Some(&runtime),
                stored.host_id,
                stored.execution_uid,
                &home.0,
                None,
            )
            .unwrap()
            .is_none()
        );
        for (data, expected) in [
            (&manual, Failure::IdentityMismatch),
            (&reserved, Failure::ManagedPaths),
        ] {
            let error = run(data, Some(runtime.clone())).await.unwrap_err();
            assert_eq!(Failure::of(&error), Some(expected), "{name}");
        }
        std::fs::remove_file(marker).unwrap();
    }
    assert!(!runtime.exists());
}

/// `agent join` refuses the installer's reserved directories before it creates a
/// key or contacts the server. The manual data directory beside them goes on to
/// the server, which here is a closed loopback port.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn join_refuses_reserved_directories_before_enrolling() {
    let home = Directory::new();
    let base = home.0.join("old");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .unwrap();
    std::fs::write(base.join(".bootstrap-owner"), b"public fixture").unwrap();
    let uid = nix::unistd::Uid::effective().as_raw();
    let invitation = serde_json::to_vec(&JoinInvitation {
        host_id: uuid::Uuid::new_v4(),
        mode: if uid == 0 {
            Mode::Rootful
        } else {
            Mode::Rootless
        },
        execution_uid: uid,
        token: "public fixture token".into(),
        ca_der: B64.encode(
            self_signed(&PKey::generate_ed25519().unwrap())
                .to_der()
                .unwrap(),
        ),
        public_origin: "https://127.0.0.1:1".into(),
        https_der: None,
        https_system_roots: true,
        endpoint: None,
        server_name: "localhost".into(),
    })
    .unwrap();
    let url = "https://127.0.0.1:1/remote/join";
    let manual = base.join("agent");
    for (data, state) in [
        (base.join("state"), None),
        (manual.clone(), Some(base.join("sessions"))),
    ] {
        let error = join(url, &data, state.as_deref(), &invitation)
            .await
            .unwrap_err();
        assert_eq!(Failure::of(&error), Some(Failure::JoinPaths));
        assert_eq!(public_error(&error), JOIN_PATHS);
        assert_eq!(public_recovery(&error), JOIN_PATHS_RECOVERY);
        assert!(!data.exists());
    }
    let error = join(url, &manual, None, &invitation).await.unwrap_err();
    assert_eq!(Failure::of(&error), Some(Failure::Connect));
    assert!(manual.join(PENDING_JOIN_KEY).is_file());
}

/// SSH setup enrolls into its staged directory, also named `state`, while the
/// previous installation is still in place. The join check must let that and the
/// installed pair through, and refuse the installed identity directory alone.
#[cfg(target_os = "linux")]
#[test]
fn join_check_admits_staged_setup_and_the_installed_pair() {
    let home = Directory::new();
    let host_id = uuid::Uuid::new_v4();
    let uid = 12345;
    let plan = infraternal_plugin_remote::uninstall::installation(
        &host_id.simple().to_string(),
        &home.0,
        uid,
    );
    let base = plan.data.parent().unwrap();
    let staged = base.join(".bootstrap-lock/state");
    for path in [&plan.data, &plan.sessions, &staged] {
        std::fs::create_dir_all(path).unwrap();
    }
    std::fs::write(base.join(".bootstrap-owner"), b"public fixture").unwrap();
    let check =
        |data: &Path, state: Option<&Path>| check_join_paths(data, state, host_id, uid, &home.0);
    check(&staged, None).unwrap();
    check(&base.join("agent"), None).unwrap();
    check(&plan.data, Some(&plan.sessions)).unwrap();
    let error = check(&plan.data, None).unwrap_err();
    assert_eq!(Failure::of(&error), Some(Failure::JoinPaths));
}

/// An explicit standalone runtime checks each path component and both private directories.
#[cfg(target_os = "linux")]
#[test]
fn explicit_runtime_checks_path_and_exact_private_modes() {
    use infraternal_plugin_remote::runtime_lock::prepare_explicit;

    let home = Directory::new();
    let base = home.0.join("parent");
    std::fs::create_dir(&base).unwrap();
    let state = base.join("state");
    let alias = home.0.join("alias");
    symlink(&base, &alias).unwrap();

    for invalid in [
        PathBuf::from("relative-state"),
        base.join("../parent/state"),
        base.join("./state"),
        alias.join("state"),
    ] {
        assert!(prepare_explicit(&invalid).is_err());
        assert!(!state.exists());
    }
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(prepare_explicit(&state).is_err());
    assert!(!state.exists());

    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o711)).unwrap();
    prepare_explicit(&state).unwrap();
    let sessions = state.join("sessions");
    for path in [&state, &sessions] {
        assert_eq!(std::fs::metadata(path).unwrap().mode() & 0o7777, 0o700);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o1700)).unwrap();
        assert!(prepare_explicit(&state).is_err());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::remove_dir(&sessions).unwrap();
    symlink(&base, &sessions).unwrap();
    assert!(prepare_explicit(&state).is_err());
    std::fs::remove_file(&sessions).unwrap();
    std::fs::remove_dir(&state).unwrap();
    symlink(&base, &state).unwrap();
    assert!(prepare_explicit(&state).is_err());
    std::fs::remove_file(&state).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let unsafe_error = Failure::UnsafeRuntime.error(io::ErrorKind::PermissionDenied);
    assert_eq!(public_error(&unsafe_error), UNSAFE_RUNTIME);
    assert_eq!(public_recovery(&unsafe_error), "");
}

/// Relative paths still bind to the reserved layout when they name its directories.
#[cfg(target_os = "linux")]
#[test]
fn installed_runtime_resolves_relative_arguments() {
    let home = Directory::new();
    let identity = bootstrap_identity(12345);
    let plan = infraternal_plugin_remote::uninstall::installation(
        &identity.host_id.simple().to_string(),
        &home.0,
        identity.execution_uid,
    );
    std::fs::create_dir_all(&plan.data).unwrap();
    let mut relative_root = PathBuf::new();
    for _ in std::env::current_dir().unwrap().components().skip(1) {
        relative_root.push("..");
    }
    let relative = |path: &Path| relative_root.join(path.strip_prefix("/").unwrap());
    assert!(
        bootstrap_installation(
            &relative(&plan.data),
            Some(&relative(&plan.sessions)),
            identity.host_id,
            identity.execution_uid,
            &home.0,
            None,
        )
        .unwrap()
        .is_some()
    );
}

/// Build a disposable CA certificate that OpenSSL can accept when an environment path is trusted.
fn environment_ca(key: &PKey<openssl::pkey::Private>) -> X509 {
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "environment-ca").unwrap();
    let name = name.build();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(key).unwrap();
    certificate
        .set_serial_number(
            &openssl::bn::BigNum::from_u32(1)
                .unwrap()
                .to_asn1_integer()
                .unwrap(),
        )
        .unwrap();
    certificate
        .set_not_before(&openssl::asn1::Asn1Time::from_unix(1_700_000_000).unwrap())
        .unwrap();
    certificate
        .set_not_after(&openssl::asn1::Asn1Time::from_unix(2_000_000_000).unwrap())
        .unwrap();
    certificate
        .append_extension(
            openssl::x509::extension::BasicConstraints::new()
                .critical()
                .ca()
                .build()
                .unwrap(),
        )
        .unwrap();
    certificate.sign(key, MessageDigest::null()).unwrap();
    certificate.build()
}

/// Build a client certificate whose validity starts after the machine's current time.
fn future_client_certificate(issuer: &X509, issuer_key: &PKey<openssl::pkey::Private>) -> X509 {
    let client_key = PKey::generate_ed25519().unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", "future-client").unwrap();
    let subject = subject.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&subject).unwrap();
    certificate.set_issuer_name(issuer.subject_name()).unwrap();
    certificate.set_pubkey(&client_key).unwrap();
    certificate
        .set_serial_number(
            &openssl::bn::BigNum::from_u32(2)
                .unwrap()
                .to_asn1_integer()
                .unwrap(),
        )
        .unwrap();
    certificate
        .set_not_before(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    certificate
        .set_not_after(&openssl::asn1::Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    certificate
        .append_extension(
            openssl::x509::extension::BasicConstraints::new()
                .critical()
                .build()
                .unwrap(),
        )
        .unwrap();
    certificate
        .append_extension(
            openssl::x509::extension::KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    certificate
        .append_extension(
            openssl::x509::extension::ExtendedKeyUsage::new()
                .client_auth()
                .build()
                .unwrap(),
        )
        .unwrap();
    certificate.sign(issuer_key, MessageDigest::null()).unwrap();
    certificate.build()
}

/// Report a clock hint only when OpenSSL rejects the certificate's start time.
#[test]
fn client_certificate_not_yet_valid_names_clock_skew() {
    let issuer_key = PKey::generate_ed25519().unwrap();
    let issuer = environment_ca(&issuer_key);
    let certificate = future_client_certificate(&issuer, &issuer_key);

    let reason = verify_client_certificate(&certificate, issuer.clone()).unwrap_err();
    let error = join_refused(reason);

    assert_eq!(
        Failure::of(&error),
        Some(Failure::JoinRefused(
            JoinRefusalReason::CertificateNotYetValid
        ))
    );
    assert!(public_error(&error).contains("clock"));
    assert_eq!(
        public_recovery(&error),
        JoinRefusalReason::CertificateNotYetValid.recovery_hint()
    );
}

/// Build the named HTTPS leaf for a disposable loopback server.
fn localhost_certificate(key: &PKey<openssl::pkey::Private>) -> X509 {
    localhost_leaf(key, None)
}

/// Name localhost in a self-signed fixture or a leaf signed by a separate issuer.
fn localhost_leaf(
    key: &PKey<openssl::pkey::Private>,
    issuer: Option<(&X509, &PKey<openssl::pkey::Private>)>,
) -> X509 {
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    certificate.set_subject_name(&name).unwrap();
    certificate
        .set_issuer_name(issuer.map_or(name.as_ref(), |(ca, _)| ca.subject_name()))
        .unwrap();
    certificate.set_pubkey(key).unwrap();
    certificate
        .set_not_before(&openssl::asn1::Asn1Time::from_unix(1_700_000_000).unwrap())
        .unwrap();
    certificate
        .set_not_after(&openssl::asn1::Asn1Time::from_unix(2_000_000_000).unwrap())
        .unwrap();
    let serial = openssl::bn::BigNum::from_u32(1)
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    certificate.set_serial_number(&serial).unwrap();
    let alternative = openssl::x509::extension::SubjectAlternativeName::new()
        .dns("localhost")
        .build(&certificate.x509v3_context(None, None))
        .unwrap();
    certificate.append_extension(alternative).unwrap();
    certificate
        .sign(
            issuer.map_or(key, |(_, ca_key)| ca_key),
            MessageDigest::null(),
        )
        .unwrap();
    certificate.build()
}

/// Complete a real TLS handshake with a fixture so tests observe the negotiated group.
async fn public_https_probe(
    connector: &public_https::Connector,
    key: &PKey<openssl::pkey::Private>,
    leaf: &X509,
    groups: &str,
) -> io::Result<public_https::Stream> {
    let mut peer =
        openssl::ssl::SslAcceptor::mozilla_modern_v5(openssl::ssl::SslMethod::tls_server())
            .unwrap();
    peer.set_groups_list(groups).unwrap();
    peer.set_certificate(leaf).unwrap();
    peer.set_private_key(key).unwrap();
    let peer = peer.build();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                let socket = tokio::net::TcpStream::connect(address).await?;
                connect_public_https(connector, "localhost", socket).await
            },
            async {
                let (socket, _) = listener.accept().await.unwrap();
                let ssl = openssl::ssl::Ssl::new(peer.context()).unwrap();
                let mut stream = tokio_openssl::SslStream::new(ssl, socket).unwrap();
                std::pin::Pin::new(&mut stream).accept().await
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(client.is_ok(), server.is_ok());
    client
}

/// Verify fallback on stderr and keep a hybrid-capable command quiet.
#[test]
fn only_classical_public_https_prints_the_note() {
    for (groups, expected) in [("X25519", true), ("X25519:X25519MLKEM768", false)] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "remote::tests::public_https_note_probe",
                "--ignored",
                "--nocapture",
            ])
            .env("INFRATERNAL_TEST_HTTPS_GROUPS", groups)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let note = infraternal_plugin_api::server_path::NOT_POST_QUANTUM;
        assert_eq!(
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .filter(|line| *line == note)
                .count(),
            usize::from(expected)
        );
    }
}

/// The child negotiates twice so polling on a classical origin produces just one line.
#[tokio::test]
#[ignore = "child of only_classical_public_https_prints_the_note"]
async fn public_https_note_probe() {
    let groups = std::env::var("INFRATERNAL_TEST_HTTPS_GROUPS").unwrap();
    let key = PKey::generate_ed25519().unwrap();
    let issuer_key = PKey::generate_ed25519().unwrap();
    let issuer = environment_ca(&issuer_key);
    let leaf = localhost_leaf(&key, Some((&issuer, &issuer_key)));
    let connector = outbound_tls_connector(Some(&leaf)).unwrap();
    for _ in 0..2 {
        public_https_probe(&connector, &key, &leaf, &groups)
            .await
            .unwrap();
    }
}

/// Prove environment-selected roots cannot widen the system-root TLS connector's trust store.
#[test]
fn system_https_connector_rejects_environment_selected_roots() {
    let directory = Directory::new();
    let key = PKey::generate_ed25519().unwrap();
    let certificate = localhost_certificate(&key);
    let key_path = directory.0.join("public-fixture-key.pem");
    std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let certificate_path = directory.0.join("environment-ca.pem");
    std::fs::write(&certificate_path, certificate.to_pem().unwrap()).unwrap();
    let hash_dir = directory.0.join("hash-dir");
    std::fs::create_dir(&hash_dir).unwrap();
    std::fs::write(
        hash_dir.join(format!("{:08x}.0", certificate.subject_name_hash())),
        certificate.to_pem().unwrap(),
    )
    .unwrap();

    let mut results = Vec::new();
    for (variable, path) in [
        ("SSL_CERT_FILE", certificate_path.clone()),
        ("SSL_CERT_DIR", hash_dir),
    ] {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "remote::tests::environment_root_probe",
                "--ignored",
                "--test-threads=1",
            ])
            .env_remove("SSL_CERT_FILE")
            .env_remove("SSL_CERT_DIR")
            .env(variable, path)
            .env("INFRATERNAL_TEST_HTTPS_KEY", &key_path);
        let output = child.output().unwrap();
        results.push((
            variable,
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ));
    }
    assert!(
        results.iter().all(|(_, passed, _)| *passed),
        "environment-selected roots were trusted:\n{}",
        results
            .iter()
            .map(|(variable, _, output)| format!("{variable}:\n{output}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The environment CA is never used in a public TLS handshake.
#[tokio::test]
#[ignore = "child of system_https_connector_rejects_environment_selected_roots"]
async fn environment_root_probe() {
    let key = std::env::var_os("INFRATERNAL_TEST_HTTPS_KEY").unwrap();
    let key = PKey::private_key_from_pem(&std::fs::read(key).unwrap()).unwrap();
    let connector = outbound_tls_connector(None).unwrap();
    assert!(
        public_https_probe(&connector, &key, &localhost_certificate(&key), "X25519")
            .await
            .is_err()
    );
}

/// #669: `verify_client_certificate` distinguishes future `notBefore` (client clock behind)
/// and expired `notAfter` from chain mismatches, instead of collapsing them into a generic refusal.
#[test]
fn verify_client_certificate_classifies_clock_skew() {
    let ca_key = PKey::generate_ed25519().unwrap();
    let ca = environment_ca(&ca_key);
    let leaf_key = PKey::generate_ed25519().unwrap();

    let build_leaf = |not_before: i64, not_after: i64| {
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let mut subject = openssl::x509::X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", "test-host").unwrap();
        cert.set_subject_name(&subject.build()).unwrap();
        cert.set_issuer_name(ca.subject_name()).unwrap();
        cert.set_pubkey(&leaf_key).unwrap();
        cert.set_not_before(&openssl::asn1::Asn1Time::from_unix(not_before).unwrap())
            .unwrap();
        cert.set_not_after(&openssl::asn1::Asn1Time::from_unix(not_after).unwrap())
            .unwrap();
        cert.append_extension(
            openssl::x509::extension::ExtendedKeyUsage::new()
                .client_auth()
                .build()
                .unwrap(),
        )
        .unwrap();
        cert.sign(&ca_key, MessageDigest::null()).unwrap();
        cert.build()
    };

    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let future_leaf = build_leaf(now + 600, now + 604_800 + 600);
    assert_eq!(
        verify_client_certificate(&future_leaf, ca.clone()),
        Err(JoinRefusalReason::CertificateNotYetValid)
    );

    let expired_leaf = build_leaf(now - 604_800 - 600, now - 600);
    assert_eq!(
        verify_client_certificate(&expired_leaf, ca.clone()),
        Err(JoinRefusalReason::CertificateExpired)
    );

    let backdated_leaf = build_leaf(now - 300, now - 300 + 604_800);
    assert_eq!(verify_client_certificate(&backdated_leaf, ca), Ok(()));
}

/// #669 (J1449 P2-5): headerless 400/503 responses from `/remote/join` (such as a reverse
/// proxy error) fall back to a generic refusal instead of inventing a specific reason code.
#[test]
fn headerless_join_400_and_503_fall_back_to_generic_refusal() {
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::FORBIDDEN,
    ] {
        let error = classify_join_http_error(status, None);
        assert_eq!(Failure::of(&error), Some(Failure::Refused), "{status}");
    }
    let explicit = classify_join_http_error(
        StatusCode::SERVICE_UNAVAILABLE,
        Some(JoinRefusalReason::RemoteUnavailable),
    );
    assert_eq!(
        Failure::of(&explicit),
        Some(Failure::JoinRefused(JoinRefusalReason::RemoteUnavailable))
    );
}

/// A `test-trust-anchor` build trusts the one extra CA a live test names, and nothing else (#355,
/// #483). The child gets the file only through `INFRATERNAL_TEST_TRUST_ANCHOR`: its own CA is
/// accepted, an unrelated CA is still refused, and a missing file fails closed.
#[cfg(feature = "test-trust-anchor")]
#[test]
fn test_trust_anchor_adds_only_the_named_ca() {
    let directory = Directory::new();
    let anchor_key = PKey::generate_ed25519().unwrap();
    let other_key = PKey::generate_ed25519().unwrap();
    let anchor_path = directory.0.join("anchor.pem");
    let anchor_key_path = directory.0.join("anchor-key.pem");
    let other_key_path = directory.0.join("other-key.pem");
    std::fs::write(
        &anchor_path,
        localhost_certificate(&anchor_key).to_pem().unwrap(),
    )
    .unwrap();
    std::fs::write(
        &anchor_key_path,
        anchor_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    std::fs::write(
        &other_key_path,
        other_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    let probe = |anchor: &Path, subject: &Path| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "remote::tests::test_trust_anchor_probe",
                "--ignored",
                "--test-threads=1",
            ])
            .env("INFRATERNAL_TEST_TRUST_ANCHOR", anchor)
            .env("INFRATERNAL_TEST_HTTPS_KEY", subject)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(
        probe(&anchor_path, &anchor_key_path),
        "the named CA is trusted"
    );
    assert!(
        !probe(&anchor_path, &other_key_path),
        "an unnamed CA stays untrusted"
    );
    assert!(
        !probe(&directory.0.join("missing.pem"), &anchor_key_path),
        "a missing anchor file fails closed"
    );
}

/// The extra test anchor is accepted only for the server that presents it.
#[cfg(feature = "test-trust-anchor")]
#[tokio::test]
#[ignore = "child of test_trust_anchor_adds_only_the_named_ca"]
async fn test_trust_anchor_probe() {
    let key = std::env::var_os("INFRATERNAL_TEST_HTTPS_KEY").unwrap();
    let key = PKey::private_key_from_pem(&std::fs::read(key).unwrap()).unwrap();
    let connector = outbound_tls_connector(None).unwrap();
    public_https_probe(&connector, &key, &localhost_certificate(&key), "X25519")
        .await
        .unwrap();
}

/// SSH setup copies the host's enrolled identity into its transaction before
/// joining, and a published-setup Retry joins again for the same host (#230).
/// Join must re-enroll that host's own key instead of refusing the identity;
/// an identity for any other host is still refused before any network use.
#[tokio::test]
async fn join_re_enrolls_the_same_hosts_identity_and_refuses_another_host() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let key = PKey::generate_ed25519().unwrap();
    let ca = self_signed(&key);
    let host_id = uuid::Uuid::new_v4();
    let uid = nix::unistd::Uid::effective().as_raw();
    let stored = StoredIdentity {
        host_id,
        execution_uid: uid,
        endpoint: Some("127.0.0.1:7443".parse().unwrap()),
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some(B64.encode(ca.to_der().unwrap())),
        https_system_roots: false,
        ca_der: B64.encode(ca.to_der().unwrap()),
        certificate_der: B64.encode(ca.to_der().unwrap()),
        key_der: Zeroizing::new(B64.encode(key.private_key_to_pkcs8().unwrap())),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    let bytes = serde_json::to_vec(&stored).unwrap();
    publish(&data, &bytes).unwrap();
    let invitation = |host_id| {
        serde_json::to_vec(&JoinInvitation {
            host_id,
            mode: if uid == 0 {
                Mode::Rootful
            } else {
                Mode::Rootless
            },
            execution_uid: uid,
            token: "public fixture token".into(),
            ca_der: stored.ca_der.clone(),
            public_origin: "https://localhost".into(),
            https_der: Some(stored.ca_der.clone()),
            https_system_roots: false,
            endpoint: Some("127.0.0.1:7443".parse().unwrap()),
            server_name: "localhost".into(),
        })
        .unwrap()
    };
    // The same host reaches enrollment: only the unreachable fixture server refuses it.
    let error = join(
        "https://localhost/remote/join",
        &data,
        None,
        &invitation(host_id),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The infraternal agent on this host cannot reach the server over HTTPS. Allow outbound TCP 443 to the server's public origin, then try again."
    );
    let error = join(
        "https://localhost/remote/join",
        &data,
        None,
        &invitation(uuid::Uuid::new_v4()),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "remote infraternal agent operation refused"
    );
    assert_eq!(std::fs::read(data.join("identity.json")).unwrap(), bytes);
    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 1);
}

/// Candidate identity documents are written through zeroizing buffers, with no plain JSON copy in between.
#[test]
fn candidate_identity_buffers_are_zeroizing_without_an_intermediate_json_vec() {
    fn assert_zeroizing_string(_: &Zeroizing<String>) {}
    fn assert_zeroizing_bytes(_: &Zeroizing<Vec<u8>>) {}

    let key = PKey::generate_ed25519().unwrap();
    let pkcs8 = Zeroizing::new(key.private_key_to_pkcs8().unwrap());
    let encoded = encode_candidate_key(&pkcs8);
    assert_zeroizing_string(&encoded);

    let decoded = decode_candidate_key(&encoded).unwrap();
    assert_zeroizing_bytes(&decoded);
    assert_eq!(decoded.as_slice(), pkcs8.as_slice());

    let stored = StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        endpoint: None,
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some("public issuer".into()),
        https_system_roots: false,
        ca_der: "public issuer".into(),
        certificate_der: "public certificate".into(),
        key_der: Zeroizing::new("active identity".to_owned()),
        identity_rotation: Some(StoredRotation {
            challenge: infraternal_plugin_remote::identity_rotation::Challenge {
                host_id: uuid::Uuid::new_v4(),
                operation_id: uuid::Uuid::new_v4(),
                sequence: 1,
                challenge: [1; 32],
                predecessor_fingerprint: [2; 32],
                issuer_fingerprint: [3; 32],
                issuer_generation: 1,
            },
            candidate_key_der: encoded.clone(),
            certificate_der: None,
        }),
        completed_identity_rotation: None,
    };
    // The active key is held the same way as the candidate (#559 L1).
    assert_zeroizing_string(&stored.key_der);
    let document = serialize_identity_document(&stored).unwrap();
    assert_zeroizing_bytes(&document);
    let directory = Directory::new();
    let identity_path = directory.0.join("identity.json");
    std::fs::write(&identity_path, document.as_slice()).unwrap();
    std::fs::set_permissions(
        &identity_path,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .unwrap();
    let (restored, snapshot) = load_snapshot(&directory.0).unwrap();
    assert_zeroizing_bytes(&snapshot.bytes);
    assert_eq!(
        restored
            .identity_rotation
            .unwrap()
            .candidate_key_der
            .as_str(),
        encoded.as_str(),
    );
}

/// Break-it (#230): the host id alone does not name a host. Another server
/// (a staging copy of the database, or any server that issues the same id)
/// must not take over an identity enrolled with this one: its invitation has
/// a different CA, endpoint and server name. Join must refuse it before any
/// network use and leave the enrolled identity byte-identical, as it did
/// before re-enrollment existed.
#[tokio::test]
async fn join_refuses_the_same_host_id_from_another_server() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let key = PKey::generate_ed25519().unwrap();
    let ca = self_signed(&key);
    let host_id = uuid::Uuid::new_v4();
    let uid = nix::unistd::Uid::effective().as_raw();
    let stored = StoredIdentity {
        host_id,
        execution_uid: uid,
        endpoint: Some("127.0.0.1:7443".parse().unwrap()),
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some(B64.encode(ca.to_der().unwrap())),
        https_system_roots: false,
        ca_der: B64.encode(ca.to_der().unwrap()),
        certificate_der: B64.encode(ca.to_der().unwrap()),
        key_der: Zeroizing::new(B64.encode(key.private_key_to_pkcs8().unwrap())),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    let bytes = serde_json::to_vec(&stored).unwrap();
    publish(&data, &bytes).unwrap();
    let other = self_signed(&PKey::generate_ed25519().unwrap());
    let invitation = serde_json::to_vec(&JoinInvitation {
        host_id,
        mode: if uid == 0 {
            Mode::Rootful
        } else {
            Mode::Rootless
        },
        execution_uid: uid,
        token: "public fixture token".into(),
        ca_der: B64.encode(other.to_der().unwrap()),
        public_origin: "https://localhost".into(),
        https_der: Some(B64.encode(other.to_der().unwrap())),
        https_system_roots: false,
        endpoint: Some("127.0.0.2:8443".parse().unwrap()),
        server_name: "other-server.invalid".into(),
    })
    .unwrap();
    let error = join("https://localhost/remote/join", &data, None, &invitation)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "remote infraternal agent operation refused",
        "another server's invitation reached the network with this host's key"
    );
    assert_eq!(std::fs::read(data.join("identity.json")).unwrap(), bytes);
}

/// The same server may move (#230): a changed endpoint alone does not refuse
/// re-enrollment, while a different server name does.
#[tokio::test]
async fn join_re_enrolls_for_a_moved_server_but_not_a_renamed_one() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let key = PKey::generate_ed25519().unwrap();
    let ca = self_signed(&key);
    let host_id = uuid::Uuid::new_v4();
    let uid = nix::unistd::Uid::effective().as_raw();
    let stored = StoredIdentity {
        host_id,
        execution_uid: uid,
        endpoint: Some("127.0.0.1:7443".parse().unwrap()),
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some(B64.encode(ca.to_der().unwrap())),
        https_system_roots: false,
        ca_der: B64.encode(ca.to_der().unwrap()),
        certificate_der: B64.encode(ca.to_der().unwrap()),
        key_der: Zeroizing::new(B64.encode(key.private_key_to_pkcs8().unwrap())),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    let bytes = serde_json::to_vec(&stored).unwrap();
    publish(&data, &bytes).unwrap();
    let invitation = |server_name: &str| {
        serde_json::to_vec(&JoinInvitation {
            host_id,
            mode: if uid == 0 {
                Mode::Rootful
            } else {
                Mode::Rootless
            },
            execution_uid: uid,
            token: "public fixture token".into(),
            ca_der: stored.ca_der.clone(),
            public_origin: "https://localhost".into(),
            https_der: Some(stored.ca_der.clone()),
            https_system_roots: false,
            endpoint: Some("127.0.0.2:8443".parse().unwrap()),
            server_name: server_name.into(),
        })
        .unwrap()
    };
    let url = "https://localhost/remote/join";
    let error = join(url, &data, None, &invitation("localhost"))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The infraternal agent on this host cannot reach the server over HTTPS. Allow outbound TCP 443 to the server's public origin, then try again."
    );
    let error = join(url, &data, None, &invitation("renamed.invalid"))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "remote infraternal agent operation refused"
    );
    assert_eq!(std::fs::read(data.join("identity.json")).unwrap(), bytes);
}

/// A re-enrollment never overwrites an identity that changed after its key
/// was read (#230): another join or a renewal published in between wins.
#[test]
fn replace_aborts_when_the_identity_changed_since_it_was_read() {
    let directory = Directory::new();
    let data = directory.0.join("data");
    let key = PKey::generate_ed25519().unwrap();
    let ca = self_signed(&key);
    let mut stored = StoredIdentity {
        host_id: uuid::Uuid::new_v4(),
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        endpoint: Some("127.0.0.1:7443".parse().unwrap()),
        server_name: "localhost".into(),
        public_origin: "https://localhost".into(),
        https_der: Some(B64.encode(ca.to_der().unwrap())),
        https_system_roots: false,
        ca_der: B64.encode(ca.to_der().unwrap()),
        certificate_der: B64.encode(ca.to_der().unwrap()),
        key_der: Zeroizing::new(B64.encode(key.private_key_to_pkcs8().unwrap())),
        identity_rotation: None,
        completed_identity_rotation: None,
    };
    publish(&data, &serde_json::to_vec(&stored).unwrap()).unwrap();
    let (_, snapshot) = load_snapshot(&data).unwrap();
    stored.endpoint = Some("127.0.0.3:7443".parse().unwrap());
    let renewed = serde_json::to_vec(&stored).unwrap();
    replace(&data, &renewed, None).unwrap();
    assert_eq!(
        replace(&data, b"stale re-enrollment", Some(&snapshot))
            .unwrap_err()
            .to_string(),
        "remote infraternal agent operation refused"
    );
    assert_eq!(std::fs::read(data.join("identity.json")).unwrap(), renewed);
    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 1);
    let (_, current) = load_snapshot(&data).unwrap();
    replace(&data, &renewed, Some(&current)).unwrap();
}

/// A listener bound to every address means "the public origin's host, this port".
#[tokio::test]
async fn an_unspecified_listener_dials_the_origin_host() {
    let any = Some("0.0.0.0:45681".parse().unwrap());
    assert_eq!(
        direct_endpoint(any, "https://127.0.0.1").await,
        Some("127.0.0.1:45681".parse().unwrap())
    );
    let fixed = Some("10.0.0.5:45681".parse().unwrap());
    assert_eq!(direct_endpoint(fixed, "https://ssh.kayg.org").await, fixed);
    assert_eq!(direct_endpoint(None, "https://ssh.kayg.org").await, None);
}

/// The agent's server-leaf floor survives a restart, belongs to one
/// enrollment, and reads as "no floor" when missing, foreign or malformed (#559).
#[test]
fn server_leaf_file_persists_the_floor_for_its_own_enrollment_only() {
    use infraternal_agent::server_leaf_floor::ServerLeafStore;
    let directory = Directory::new();
    let host = uuid::Uuid::new_v4();
    let file = ServerLeafFile {
        data: directory.0.clone(),
        host,
    };
    assert_eq!(file.load(), None);
    file.remember(1_800_000_000).unwrap();
    file.remember(1_800_086_400).unwrap();
    assert_eq!(file.load(), Some(1_800_086_400));
    let metadata = std::fs::metadata(directory.0.join(ServerLeafFile::NAME)).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::read_dir(&directory.0).unwrap().count(),
        1,
        "no pending file may be left behind"
    );
    assert_eq!(
        ServerLeafFloor::newest(&ServerLeafFile::floor(&directory.0, host)),
        Some(1_800_086_400)
    );
    let other = ServerLeafFile {
        data: directory.0.clone(),
        host: uuid::Uuid::new_v4(),
    };
    assert_eq!(
        other.load(),
        None,
        "another enrollment's floor must not apply"
    );
    std::fs::write(directory.0.join(ServerLeafFile::NAME), b"not a floor\n").unwrap();
    assert_eq!(file.load(), None);
}

/// Answer one HTTPS request to `localhost` with 204 and hand back what it said.
#[cfg(all(machine_up, target_os = "linux"))]
fn one_request_server(
    key: &PKey<openssl::pkey::Private>,
) -> (
    String,
    X509,
    std::thread::JoinHandle<Option<String>>,
    std::sync::mpsc::Sender<()>,
) {
    use openssl::ssl::{SslAcceptor, SslMethod};
    use std::io::{Read, Write};

    let certificate = localhost_certificate(key);
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_private_key(key).unwrap();
    acceptor.set_certificate(&certificate).unwrap();
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let (stop, stopped) = std::sync::mpsc::channel();
    let served = std::thread::spawn(move || {
        let socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if stopped.try_recv().is_ok() {
                        return None;
                    }
                    // sleep: polls the listener so the test can stop a server nobody dials.
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        };
        socket.set_nonblocking(false).ok()?;
        socket.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let mut stream = acceptor.accept(socket).ok()?;
        let mut request = Vec::new();
        let mut chunk = [0; 2048];
        // The body is one small JSON object, so its closing brace ends the request.
        while !(request.ends_with(b"}") && request.windows(4).any(|part| part == b"\r\n\r\n")) {
            let read = stream.read(&mut chunk).ok().filter(|read| *read > 0)?;
            request.extend_from_slice(&chunk[..read]);
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
            .ok()?;
        let _ = stream.shutdown();
        String::from_utf8(request).ok()
    });
    (origin, certificate, served, stop)
}

/// #713: a join whose service never started asks the server to drop its record, as a
/// command that asks again (#717). A join that finished asks nothing.
#[cfg(all(machine_up, target_os = "linux"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_join_asks_the_server_to_drop_its_record() {
    for failed in [false, true] {
        let directory = Directory::new();
        let data = directory.0.join("data");
        let key = PKey::generate_ed25519().unwrap();
        let (origin, https, served, stop) = one_request_server(&key);
        let der = B64.encode(https.to_der().unwrap());
        let mut stored = bootstrap_identity(nix::unistd::Uid::effective().as_raw());
        stored.public_origin = origin;
        stored.https_der = Some(der.clone());
        stored.ca_der = der.clone();
        stored.certificate_der = der;
        stored.key_der = Zeroizing::new(B64.encode(key.private_key_to_pkcs8().unwrap()));
        publish(&data, &serde_json::to_vec(&stored).unwrap()).unwrap();
        let finished = if failed { Err("service") } else { Ok(()) };
        let settled = crate::up::settle_join(finished, &data, stored.host_id).await;
        assert_eq!(settled, finished);
        stop.send(()).ok();
        let request = served.join().unwrap();
        if !failed {
            assert_eq!(request, None, "a finished join keeps its record");
            continue;
        }
        let request = request.expect("the server was asked");
        assert!(
            request.starts_with("POST /remote/local-retirement HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains("prefer: respond-async\r\n"), "{request}");
        assert!(request.contains("\"unfinished\":true"), "{request}");
    }
}

/// Without `--data`, `agent run` and `agent join` use the folder `infraternal up` installs into on
/// a Mac, so a joined Mac's plain `infraternal agent run` finds its identity (#802).
#[cfg(all(target_os = "macos", feature = "plugin-mesh"))]
#[test]
fn macos_default_agent_data_is_the_up_install_folder() {
    let expected = if nix::unistd::Uid::effective().is_root() {
        PathBuf::from("/var/lib/infraternal/agent")
    } else {
        let home = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
            .unwrap()
            .expect("registered account")
            .dir;
        infraternal_plugin_mesh::macos_user_mode::user_install_base(&home).join("agent")
    };
    assert_eq!(default_data().unwrap(), expected);
    assert!(!expected.to_string_lossy().contains(".local/share"));
}

/// Linux keeps the XDG data folder for a manual `agent join` / `agent run`.
#[cfg(not(target_os = "macos"))]
#[test]
fn linux_default_agent_data_is_the_xdg_folder() {
    let data = default_data().unwrap();
    assert!(data.ends_with("infraternal/agent"), "{}", data.display());
    assert!(
        !data
            .to_string_lossy()
            .contains("Library/Application Support")
    );
}

/// A FIFO at the identity's or the pending join key's name is refused at once, never waited
/// on: `server init`'s enrolled-origin read and `up`'s recovery would otherwise hang until
/// something wrote to it (#901).
#[cfg(target_os = "linux")]
#[test]
fn a_fifo_at_the_identity_or_pending_key_is_refused_without_blocking() {
    let directory = Directory::new();
    let mode = nix::sys::stat::Mode::from_bits_truncate(0o600);
    nix::unistd::mkfifo(&directory.0.join("identity.json"), mode).unwrap();
    nix::unistd::mkfifo(&directory.0.join(PENDING_JOIN_KEY), mode).unwrap();
    assert!(load_snapshot(&directory.0).is_err());
    assert!(read_pending_key(&directory.0).is_err());
}
