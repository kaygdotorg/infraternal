//! Proves the composite release key handover on a real root server (#823, D224, D434).
//!
//! This ignored test runs inside the throwaway NixOS microVM of `scripts/update-proof-vm`
//! (inputs built with `PROOF=handover`), never on a shared host. Every build in it is a
//! `staging-trust` build, so it trusts one throwaway composite key made for the run, and
//! nothing else: the shape of every binary from the handover release on.
//!
//! 1. **Start.** The `handover` build runs as the VM's `infraternal-proof.service` from the
//!    boot pointer, with its CA unlocked by a real passkey ceremony, exactly as in the S4
//!    proof.
//! 2. **Ed25519 only.** The channel offers `ed25519_only`: its list carries only the
//!    OpenSSH `SHA256SUMS.sig` by a throwaway Ed25519 key, the format older servers read.
//!    The server checks it, records a failed check, stages nothing and keeps running the
//!    `handover` build from an unmoved boot pointer.
//! 3. **Composite.** The channel offers `composite`, signed with the run's composite key.
//!    The server stages it, applies it warm (same PID, CA still unlocked) and moves the
//!    boot pointer to it.
//!
//! Every step prints one `UPDATE case=… ` line; the VM script collects them.
use super::*;

/// This proof's HTTP listener.
const HANDOVER_LISTEN: &str = "127.0.0.1:4831";
/// This proof's remote (infraternal agent) listener.
const HANDOVER_REMOTE: &str = "127.0.0.1:4832";
/// This proof's loopback release bucket.
const HANDOVER_BUCKET: &str = "127.0.0.1:4833";

/// The three builds of this proof, oldest first, from `INFRATERNAL_UPDATE_TEST_VERSIONS`.
struct Builds {
    /// The running build, which trusts only the run's composite key.
    handover: String,
    /// A newer release whose list is signed Ed25519-only.
    ed25519_only: String,
    /// A newer release signed with the run's composite key.
    composite: String,
}
impl Builds {
    /// Read the builds from the environment.
    fn from_environment() -> Self {
        let versions = std::env::var("INFRATERNAL_UPDATE_TEST_VERSIONS").unwrap();
        let [handover, ed25519_only, composite]: [String; 3] = versions
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        Self {
            handover,
            ed25519_only,
            composite,
        }
    }
}

/// The handover proof; see the module docs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "root staging proof; runs inside scripts/update-proof-vm with PROOF=handover (#823)"]
async fn composite_only_after_handover() {
    std::panic::set_hook(Box::new(|failure| {
        if let Some(location) = failure.location() {
            // A panic payload can contain credentials; report only source location.
            println!(
                "UPDATE failure_file={} failure_line={}",
                location.file(),
                location.line()
            );
        }
    }));
    assert!(nix::unistd::Uid::effective().is_root());
    let root = PathBuf::from(std::env::var_os("INFRATERNAL_DEPLOY_TEST_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    assert!(staging_root_is_allowed(&root));
    let builds = Builds::from_environment();
    let releases = root.join("releases");
    // The inputs are what this proof claims: one release without any composite signature.
    assert!(
        !releases
            .join(&builds.ed25519_only)
            .join("SHA256SUMS.csig")
            .exists()
    );
    assert!(
        releases
            .join(&builds.ed25519_only)
            .join("SHA256SUMS.sig")
            .is_file()
    );
    let bucket = Bucket::at(HANDOVER_BUCKET.parse().unwrap(), release_files(&releases));
    announce(&bucket, Some(&builds.handover));

    let mut f = shipping_auth_fixture().await;
    let data = f.root.join("db");
    let database = data.join("infraternal.sqlite");
    let address: SocketAddr = HANDOVER_LISTEN.parse().unwrap();
    let remote: SocketAddr = HANDOVER_REMOTE.parse().unwrap();
    let ca = data.join("remote-ca");
    std::fs::DirBuilder::new().mode(0o700).create(&ca).unwrap();
    private_write(&ca.join("pending"), &[]);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let bootstrap = crate::ca_bootstrap::BootstrapConfig {
        directory: ca.clone(),
        name: "auth.example.test".into(),
        address: remote,
        deferred: false,
    };
    drop(
        crate::ca_bootstrap::publish_first(&bootstrap, &f.auth.user, 1, &[3; 32], &[7; 32], now)
            .unwrap(),
    );
    // The handover build installed under updates/releases/ and started through the boot pointer.
    let updates = data.join("updates");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(updates.join("releases"))
        .unwrap();
    let installed = updates.join("releases").join(&builds.handover);
    let copied = Command::new("cp")
        .args(["-a"])
        .arg(releases.join(&builds.handover))
        .arg(&installed)
        .status()
        .unwrap();
    assert!(copied.success());
    std::fs::set_permissions(
        installed.join(IMAGE),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        Path::new("releases").join(&builds.handover),
        updates.join("current"),
    )
    .unwrap();
    release_setting(&database, true).await;
    f.auth.auth.pool.close().await;

    let _ = std::fs::remove_file(POINTER);
    std::os::unix::fs::symlink(&updates, POINTER).unwrap();
    let arguments = format!(
        "server --listen {address} --remote-listen {remote} --public-origin {ORIGIN} --behind-proxy --trusted-proxy 127.0.0.1 --remote-ca-dir {} --data {}",
        ca.display(),
        data.display()
    );
    private_write(
        Path::new(ENVIRONMENT),
        format!(
            "INFRATERNAL_STAGING_BUILDS_ORIGIN=http://{HANDOVER_BUCKET}\nINFRATERNAL_STAGING_UPDATE_SECONDS={STEP}\nRUST_LOG=info\nINFRATERNAL_PROOF_ARGS=\"{arguments}\"\n"
        )
        .as_bytes(),
    );
    let started = Command::new("systemctl")
        .args(["start", UNIT])
        .status()
        .unwrap();
    assert!(started.success(), "the proof unit started");
    let pid = main_pid();
    assert_ne!(pid, 0);
    serving(address).await;
    unlock(address, &f.auth.session, &mut f.auth.software).await;
    let digest = |version: &str| file_digest(&releases.join(version).join(IMAGE));
    assert_eq!(running_digest(pid), digest(&builds.handover));
    let pointer = || std::fs::read_link(updates.join("current")).unwrap();
    println!(
        "UPDATE ready unit={UNIT} pid={pid} ca_unlocked=true running={}",
        builds.handover
    );

    // 2. An Ed25519-only release is checked and refused; nothing is staged or applied.
    announce(&bucket, Some(&builds.ed25519_only));
    let checked_from = update_state(&data).last_check;
    wait_for(
        Duration::from_secs(120),
        "two checks of the Ed25519-only release",
        || {
            let state = update_state(&data);
            state.last_check != checked_from && state.failures >= 2
        },
    )
    .await;
    let state = update_state(&data);
    assert_eq!(state.staged, None, "nothing was staged");
    assert_ne!(
        state.available.as_deref(),
        Some(builds.ed25519_only.as_str())
    );
    assert!(!updates.join("staged").exists());
    assert_eq!(main_pid(), pid);
    assert_eq!(running_digest(pid), digest(&builds.handover));
    assert_eq!(pointer(), Path::new("releases").join(&builds.handover));
    println!(
        "UPDATE case=ed25519_only version={} outcome=refused last_error={:?} failures={} staged=none same_pid=true pointer_unchanged=true",
        builds.ed25519_only, state.last_error, state.failures
    );

    // 3. The composite-signed release is staged and applied warm.
    announce(&bucket, Some(&builds.composite));
    let state = wait_outcome(
        &data,
        Duration::from_secs(300),
        &builds.composite,
        "applied",
    )
    .await;
    serving(address).await;
    assert_eq!(main_pid(), pid, "one server process throughout");
    assert_eq!(running_digest(pid), digest(&builds.composite));
    assert!(
        ca_unlocked(address, &f.auth.session).await,
        "the CA stayed unlocked"
    );
    assert_eq!(pointer(), Path::new("releases").join(&builds.composite));
    println!(
        "UPDATE case=composite version={} outcome={} same_pid=true ca_unlocked=true pointer={}",
        builds.composite,
        state.applied.as_ref().unwrap().outcome,
        pointer().display()
    );
    let _ = Command::new("systemctl").args(["stop", UNIT]).status();
}
