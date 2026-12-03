//! A repeated "trust this host key" for the same pending key must answer success, and a different key must not.
//!
//! The person's second or third click on "Trust and continue" (a double-click, or a slow screen) sends the same
//! confirmation again. The first one pins the key and consumes the challenge, so the repeat used to be refused
//! with the generic host-key error even though the key was already trusted. These tests use stand-in `ssh` and
//! `ssh-keyscan` programs, so they need no network and no sshd; only the system `ssh` (for `-G`) and
//! `ssh-keygen` are real.
#![allow(clippy::unwrap_used, clippy::expect_used)]

/// Shared scratch-directory helper for the SSH fixtures.
mod common;
use infraternal_plugin_ssh::{
    model::{Destination, Failure, FailureKind, MeshEvidence},
    openssh::OpenSsh,
    transport::{ConfirmationAuthority, Credentials, Operation, SshTransport},
    trust::{TrustedOpenSsh, forget_pin},
};
use std::{
    io::Write as _,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// A confirmation authority that is either live or revoked.
struct Authority(bool);
impl ConfirmationAuthority for Authority {
    fn authorize(&self) -> Operation<'_, ()> {
        Box::pin(async move {
            if self.0 {
                Ok(())
            } else {
                Err(Failure::new(
                    FailureKind::Auth,
                    "Confirmation authority was revoked.",
                ))
            }
        })
    }
}

/// Writes an executable script into `path`.
fn script(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Creates a private fixture root and a trust store whose SSH refuses an unknown key.
/// Its key scan returns one fresh key for the confirmation under test.
fn rig(root: &Path) -> (TrustedOpenSsh, Destination) {
    rig_with_pins(root, root.join("pins"))
}

/// Give an independent SSH fixture access to a shared private pin directory.
fn rig_with_pins(root: &Path, pins: PathBuf) -> (TrustedOpenSsh, Destination) {
    // Short paths use this root directly for credential helpers, whose private-root
    // check predates these tests. A default-mode directory fails before SSH runs;
    // longer paths can hide that fixture error by selecting the private runtime root.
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
    // `-G` prints the effective configuration for real; every other call is a connection that the stand-in
    // refuses as `ssh` does for an unknown host key.
    let ssh = root.join("ssh");
    script(
        &ssh,
        &format!(
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = -G ] && exec /usr/bin/ssh -F '{}' \"$@\"; done\necho 'Host key verification failed.' >&2\nexit 255\n",
            config.display()
        ),
    );
    let key = root.join("host-key");
    assert!(
        Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    let public = std::fs::read_to_string(root.join("host-key.pub")).unwrap();
    let mut fields = public.split_whitespace();
    let line = format!(
        "scanned {} {}\n",
        fields.next().unwrap(),
        fields.next().unwrap()
    );
    let scan_output = root.join("scan-output");
    std::fs::write(&scan_output, line).unwrap();
    let keyscan = root.join("ssh-keyscan");
    script(
        &keyscan,
        &format!("#!/bin/sh\ncat '{}'\n", scan_output.display()),
    );
    let trust = TrustedOpenSsh::new(
        OpenSsh {
            ssh,
            ssh_agent: "unused".into(),
            ssh_add: "unused".into(),
            ssh_keyscan: keyscan,
            ssh_keygen: "/usr/bin/ssh-keygen".into(),
            askpass_binary: "unused".into(),
            tcp_connector: None,
            scratch: root.to_path_buf(),
            command_timeout: Duration::from_secs(5),
        },
        pins,
    );
    (trust, Destination::parse("user@repeat.invalid").unwrap())
}

/// Opens the destination and returns the host-key failure with its challenge and fingerprint.
async fn observe(trust: &TrustedOpenSsh, destination: &Destination) -> (String, String) {
    let failure = trust
        .open(
            destination.clone(),
            Credentials::Network,
            MeshEvidence::default(),
        )
        .await
        .err()
        .expect("an unknown key must refuse before sign-in");
    assert_eq!(failure.kind, FailureKind::HostKey, "{failure:?}");
    (
        failure.host_key_challenge().unwrap().to_string(),
        failure.fingerprints[0].clone(),
    )
}

#[tokio::test]
/// The same confirmation sent again, one after another, answers success and writes exactly one pin.
async fn the_same_confirmation_repeated_answers_success_and_pins_once() {
    let scratch = common::scratch();
    let root = scratch.join(format!("repeat-{}", uuid::Uuid::new_v4().simple()));
    let (trust, destination) = rig(&root);
    let (challenge, fingerprint) = observe(&trust, &destination).await;
    let live = Authority(true);
    trust
        .confirm_host_key(destination.clone(), &challenge, &fingerprint, &live)
        .await
        .expect("the first confirmation pins the key");
    let pins = || std::fs::read_dir(root.join("pins")).unwrap().count();
    assert_eq!(pins(), 1);
    for repeat in 2..=3 {
        trust
            .confirm_host_key(destination.clone(), &challenge, &fingerprint, &live)
            .await
            .unwrap_or_else(|_| {
                panic!("confirmation {repeat} of the same key must answer success")
            });
    }
    assert_eq!(pins(), 1, "a repeat must not write another pin");
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
/// Three identical confirmations that arrive together all answer success: they take turns, none loses the consumed challenge.
async fn simultaneous_identical_confirmations_all_succeed() {
    let scratch = common::scratch();
    let root = scratch.join(format!("race-{}", uuid::Uuid::new_v4().simple()));
    let (trust, destination) = rig(&root);
    let (challenge, fingerprint) = observe(&trust, &destination).await;
    let live = Authority(true);
    let (a, b, c) = tokio::join!(
        trust.confirm_host_key(destination.clone(), &challenge, &fingerprint, &live),
        trust.confirm_host_key(destination.clone(), &challenge, &fingerprint, &live),
        trust.confirm_host_key(destination.clone(), &challenge, &fingerprint, &live),
    );
    assert!(a.is_ok() && b.is_ok() && c.is_ok(), "{a:?} {b:?} {c:?}");
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
/// A repeat is only for the exact key that was pinned: another key, another destination, a revoked sign-in or an unknown challenge stay refused.
async fn a_repeat_with_another_key_or_revoked_authority_is_still_refused() {
    let scratch = common::scratch();
    let root = scratch.join(format!("other-{}", uuid::Uuid::new_v4().simple()));
    let (trust, destination) = rig(&root);
    let (challenge, fingerprint) = observe(&trust, &destination).await;
    trust
        .confirm_host_key(
            destination.clone(),
            &challenge,
            &fingerprint,
            &Authority(true),
        )
        .await
        .unwrap();
    // A different (well-formed) key for the same challenge is never "already trusted".
    let other = format!("SHA256:{}", "a".repeat(43));
    assert!(
        trust
            .confirm_host_key(destination.clone(), &challenge, &other, &Authority(true))
            .await
            .is_err(),
        "a different key must stay refused"
    );
    // The same key for another destination is refused too.
    assert!(
        trust
            .confirm_host_key(
                Destination::parse("user@elsewhere.invalid").unwrap(),
                &challenge,
                &fingerprint,
                &Authority(true)
            )
            .await
            .is_err(),
        "another destination must stay refused"
    );
    // A repeat is not a way around a revoked sign-in.
    assert!(
        trust
            .confirm_host_key(
                destination.clone(),
                &challenge,
                &fingerprint,
                &Authority(false)
            )
            .await
            .is_err(),
        "a repeat still needs live authority"
    );
    // A challenge nobody issued is refused.
    assert!(
        trust
            .confirm_host_key(
                destination.clone(),
                &uuid::Uuid::new_v4().to_string(),
                &fingerprint,
                &Authority(true)
            )
            .await
            .is_err(),
        "an unknown challenge must stay refused"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

/// The one pin file the rig has written, as `(path, text)`.
fn the_pin(root: &Path) -> (std::path::PathBuf, String) {
    let mut files: Vec<_> = std::fs::read_dir(root.join("pins"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1, "the rig writes exactly one pin");
    let path = files.pop().unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    (path, text)
}

/// Publish and forget a pin at the SHA-256 filename used before the digest upgrade.
#[tokio::test]
async fn host_pin_keeps_its_legacy_filename() {
    let scratch = common::scratch();
    let root = scratch.join(format!("legacy-{}", uuid::Uuid::new_v4().simple()));
    let (trust, destination) = rig(&root);
    let (challenge, fingerprint) = observe(&trust, &destination).await;
    trust
        .confirm_host_key(destination, &challenge, &fingerprint, &Authority(true))
        .await
        .unwrap();

    let pins = root.join("pins");
    let legacy = pins.join("cdb5436ce243eeb9093e94e66284552ccefddc3fc8e8602769df0463be144ee2.pub");
    assert_eq!(the_pin(&root).0, legacy);
    forget_pin(&pins, "repeat.invalid").unwrap();
    assert!(!legacy.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

/// A repeat answers "trusted" only while the pin it wrote is still there: a pin that was forgotten stays refused.
#[tokio::test]
async fn a_repeat_after_the_pin_was_deleted_is_refused() {
    let scratch = common::scratch();
    let root = scratch.join(format!("gone-{}", uuid::Uuid::new_v4().simple()));
    let (trust, destination) = rig(&root);
    let (challenge, fingerprint) = observe(&trust, &destination).await;
    let live = Authority(true);
    trust
        .confirm_host_key(destination.clone(), &challenge, &fingerprint, &live)
        .await
        .unwrap();
    let (pin, _) = the_pin(&root);
    std::fs::remove_file(pin).unwrap();
    assert!(
        trust
            .confirm_host_key(destination.clone(), &challenge, &fingerprint, &live)
            .await
            .is_err(),
        "a repeat must not report a key as trusted after its pin was forgotten"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

/// A repeat is refused when another key has replaced the pin since.
#[tokio::test]
async fn a_repeat_after_the_pin_was_replaced_by_another_key_is_refused() {
    let scratch = common::scratch();
    let root = scratch.join(format!("swap-{}", uuid::Uuid::new_v4().simple()));
    let (trust, destination) = rig(&root);
    let (challenge, fingerprint) = observe(&trust, &destination).await;
    let live = Authority(true);
    trust
        .confirm_host_key(destination.clone(), &challenge, &fingerprint, &live)
        .await
        .unwrap();
    let other = root.join("other-key");
    assert!(
        Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&other)
            .status()
            .unwrap()
            .success()
    );
    let other_public = std::fs::read_to_string(root.join("other-key.pub")).unwrap();
    let (pin, text) = the_pin(&root);
    let mut fields: Vec<_> = text.split_whitespace().collect();
    fields[2] = other_public.split_whitespace().nth(1).unwrap();
    std::fs::write(&pin, format!("{}\n", fields.join(" "))).unwrap();
    assert!(
        trust
            .confirm_host_key(destination.clone(), &challenge, &fingerprint, &live)
            .await
            .is_err(),
        "a repeat must not report the old key as trusted once the pin holds another"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

/// A confirmation that waits on its sign-in check must not hold up another host's confirmation.
///
/// Host A's authority check blocks until host B has finished. If confirmations shared one server-wide
/// queue, B could never finish and the timeout around B would fire. The timeout is a deadlock guard, not a
/// speed budget.
#[tokio::test]
async fn confirmations_for_different_hosts_do_not_wait_for_each_other() {
    /// Blocks `authorize` until the receiver side is released.
    struct Gate(std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>);
    impl ConfirmationAuthority for Gate {
        fn authorize(&self) -> Operation<'_, ()> {
            Box::pin(async move {
                let held = self.0.lock().unwrap().take();
                if let Some(release) = held {
                    let _ = release.await;
                }
                Ok(())
            })
        }
    }
    let scratch = common::scratch();
    let root = scratch.join(format!("hosts-{}", uuid::Uuid::new_v4().simple()));
    let (trust, first) = rig(&root);
    let second = Destination::parse("user@second.invalid").unwrap();
    let (challenge_a, print_a) = observe(&trust, &first).await;
    let (challenge_b, print_b) = observe(&trust, &second).await;
    let (release, held) = tokio::sync::oneshot::channel();
    let gate = Gate(std::sync::Mutex::new(Some(held)));
    let slow = trust.confirm_host_key(first.clone(), &challenge_a, &print_a, &gate);
    let quick = async {
        // Let the slow one start and reach its held authority check first.
        // sleep: ordering only, the slow confirmation must be inside authorize before the other begins.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        let done = tokio::time::timeout(
            Duration::from_secs(10),
            trust.confirm_host_key(second.clone(), &challenge_b, &print_b, &Authority(true)),
        )
        .await;
        let waited = started.elapsed();
        let _ = release.send(());
        (done, waited)
    };
    let (a, (b, waited)) = tokio::join!(slow, quick);
    assert!(a.is_ok(), "{a:?}");
    assert!(
        matches!(b, Ok(Ok(()))),
        "host B was held up behind host A for {waited:?}: {b:?}"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

/// Two processes hold first-contact observations for different keys before either publishes.
#[tokio::test]
async fn concurrent_processes_cannot_publish_during_another_processs_pin_write() {
    let scratch = common::scratch();
    let shared = scratch.join(format!("pins-{}", uuid::Uuid::new_v4().simple()));
    let first_root = scratch.join(format!("pin-a-{}", uuid::Uuid::new_v4().simple()));
    let second_root = scratch.join(format!("pin-b-{}", uuid::Uuid::new_v4().simple()));
    let (mut first, first_key) = observed_child(&first_root, &shared, false).await;
    let (mut second, second_key) = observed_child(&second_root, &shared, true).await;
    assert_ne!(first_key, second_key);

    // Hold the same publication boundary while the first child tries to publish.
    // Older clients ignore this lock and replace the shared first-contact state.
    let directory = std::fs::File::open(&shared).unwrap();
    let locked = nix::fcntl::Flock::lock(directory, nix::fcntl::FlockArg::LockExclusive).unwrap();
    assert!(release_child(&mut first).await.success());
    assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
    drop(locked);

    assert!(release_child(&mut second).await.success());
    assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 1);
    for directory in [&first_root, &second_root, &shared] {
        std::fs::remove_dir_all(directory).unwrap();
    }
}

/// Launch the test binary as an independent client and wait until its observation is ready.
async fn observed_child(
    root: &Path,
    shared: &Path,
    allow: bool,
) -> (tokio::process::Child, String) {
    use tokio::io::AsyncBufReadExt as _;
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "first_contact_process", "--nocapture"])
        .env("IF_TEST_PIN_ROOT", root)
        .env("IF_TEST_PIN_SHARED", shared)
        .env("IF_TEST_PIN_ALLOW", if allow { "yes" } else { "no" })
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = tokio::io::BufReader::new(child.stdout.take().unwrap());
    let fingerprint = tokio::time::timeout(Duration::from_secs(10), async {
        let mut line = String::new();
        loop {
            assert!(
                output.read_line(&mut line).await.unwrap() > 0,
                "child should publish its observation"
            );
            if let Some((_, fingerprint)) = line.trim_end().split_once("observed ") {
                break fingerprint.to_owned();
            }
            line.clear();
        }
    })
    .await
    .unwrap();
    child.stdout = Some(output.into_inner());
    (child, fingerprint)
}

/// Allow just this child to confirm, then wait for its bounded exit.
async fn release_child(child: &mut tokio::process::Child) -> std::process::ExitStatus {
    drop(child.stdin.take());
    tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap()
}

/// Child entry point for the publication test. No connection reaches a real SSH peer.
#[tokio::test]
async fn first_contact_process() {
    let Some(root) = std::env::var_os("IF_TEST_PIN_ROOT") else {
        return;
    };
    let shared = PathBuf::from(std::env::var_os("IF_TEST_PIN_SHARED").unwrap());
    let (trust, destination) = rig_with_pins(Path::new(&root), shared);
    let (challenge, fingerprint) = observe(&trust, &destination).await;
    println!("observed {fingerprint}");
    std::io::stdout().flush().unwrap();
    // The parent closes stdin once it wants this process to try publication.
    assert_eq!(
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap(),
        0
    );
    let result = trust
        .confirm_host_key(destination, &challenge, &fingerprint, &Authority(true))
        .await;
    assert_eq!(
        result.is_ok(),
        std::env::var("IF_TEST_PIN_ALLOW").as_deref() == Ok("yes")
    );
}
