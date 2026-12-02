//! A retried direct SSH login must not serve its password to a different target (#580, D416).
//!
//! A stand-in `ssh` prints the diagnostic receipts that stock OpenSSH logs before it asks for
//! a password, then runs the real private askpass route and records whether the password arrived.
//! The stand-in only needs `ssh -G` from the real client, so these tests need no network and no sshd.
#![allow(clippy::unwrap_used, clippy::expect_used)]

/// Shared scratch-directory helper for the SSH fixtures.
mod common;
use infraternal_plugin_ssh::{
    model::{Destination, FailureKind},
    openssh::OpenSsh,
    transport::{Credentials, DirectTarget, Secret},
    trust::TrustedOpenSsh,
};
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    process::Command,
    time::Duration,
};

/// The key the saved setup authenticated.
fn saved_key() -> String {
    format!("SHA256:{}", "a".repeat(43))
}

/// The key a retargeted alias presents.
fn other_key() -> String {
    format!("SHA256:{}", "b".repeat(43))
}

/// The saved target, as the first run recorded it.
fn saved(host: &str) -> DirectTarget {
    serde_json::from_value(serde_json::json!({
        "user": "user", "host": host, "port": 22,
        "peer": "127.0.0.1", "fingerprint": saved_key(),
    }))
    .unwrap()
}

/// Build a private root whose `ssh` shows `key` as the server key, then asks for the password.
/// The stand-in leaves `spawned` when it starts a connection and `delivered` with the helper's
/// exit status once the private route answers (0 = the password arrived).
fn rig(root: &Path, key: &str) -> TrustedOpenSsh {
    std::fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    let known = root.join("known");
    std::fs::write(&known, "").unwrap();
    let config = root.join("config");
    std::fs::write(
        &config,
        format!(
            "Host *\n UserKnownHostsFile {}\n GlobalKnownHostsFile /dev/null\n IdentityFile none\n",
            known.display()
        ),
    )
    .unwrap();
    let helper = root.join("reply");
    assert!(
        Command::new("cc")
            .args(["-O2", "-o"])
            .arg(&helper)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prompt-reply.c"))
            .status()
            .unwrap()
            .success()
    );
    let ssh = root.join("ssh");
    std::fs::write(
        &ssh,
        format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do [ \"$a\" = -G ] && exec /usr/bin/ssh -F '{config}' \"$@\"; done\n\
             : > '{root}/spawned'\n\
             echo 'debug1: sshconnect.c:ssh_connect_direct():522 (bin=ssh, pid=1): Connecting to fixture [127.0.0.1] port 22.' >&2\n\
             echo 'debug1: sshconnect.c:verify_host_key():1514 (bin=ssh, pid=1): Server host key: ssh-ed25519 {key}' >&2\n\
             sleep 1\n\
             INFRATERNAL_PROMPT_FIXTURE=\"$INFRATERNAL_SSH_ASKPASS_SOCKET\" \"$SSH_ASKPASS\" \"user@fixture's password: \"\n\
             echo $? > '{root}/delivered'\n\
             echo 'Permission denied (password).' >&2\n\
             exit 255\n",
            config = config.display(),
            root = root.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
    TrustedOpenSsh::new(
        OpenSsh {
            ssh,
            ssh_agent: "unused".into(),
            ssh_add: "unused".into(),
            ssh_keyscan: "unused".into(),
            ssh_keygen: "/usr/bin/ssh-keygen".into(),
            askpass_binary: helper,
            tcp_connector: None,
            scratch: root.to_path_buf(),
            command_timeout: Duration::from_secs(10),
        },
        root.join("pins"),
    )
}

/// The login secret the helper compares against.
fn password() -> Credentials {
    Credentials::Password(Secret::new(b"synthetic-reply".to_vec()))
}

#[tokio::test]
/// Control: the saved peer and key release the password. Without this the refusals below prove nothing.
async fn the_saved_peer_and_key_receive_the_password() {
    let scratch = common::scratch();
    let root = scratch.join(format!(
        "g-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    let trust = rig(&root, &saved_key());
    let destination = Destination::parse("user@fixture.invalid").unwrap();
    let _ = trust
        .open_direct(destination, password(), Some(&saved("fixture.invalid")))
        .await;
    assert_eq!(
        std::fs::read_to_string(root.join("delivered"))
            .unwrap()
            .trim(),
        "0",
        "the matching target must receive the password"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
/// A trusted host with another key never receives the password, and the failure says the target changed.
async fn a_changed_host_key_never_receives_the_password() {
    let scratch = common::scratch();
    let root = scratch.join(format!(
        "g-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    let trust = rig(&root, &other_key());
    let destination = Destination::parse("user@fixture.invalid").unwrap();
    let failure = trust
        .open_direct(destination, password(), Some(&saved("fixture.invalid")))
        .await
        .err()
        .expect("a changed key must refuse");
    assert_eq!(failure.kind, FailureKind::HostKey, "{failure:?}");
    assert!(
        failure.to_string().contains("differs from the saved setup"),
        "{failure}"
    );
    // sleep: let the stand-in finish its 1 s pause to confirm it never writes the delivered marker.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        !root.join("delivered").exists(),
        "the password reached a target that is not the saved one"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
/// An alias that now selects another host refuses before any SSH process starts.
async fn a_retargeted_alias_refuses_before_ssh_starts() {
    let scratch = common::scratch();
    let root = scratch.join(format!(
        "g-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    let trust = rig(&root, &saved_key());
    let destination = Destination::parse("user@fixture.invalid").unwrap();
    let failure = trust
        .open_direct(destination, password(), Some(&saved("original.invalid")))
        .await
        .err()
        .expect("a changed host must refuse");
    assert_eq!(failure.kind, FailureKind::HostKey, "{failure:?}");
    assert!(!root.join("spawned").exists(), "no connection may start");
    assert!(!root.join("delivered").exists());
    std::fs::remove_dir_all(&root).unwrap();
}
