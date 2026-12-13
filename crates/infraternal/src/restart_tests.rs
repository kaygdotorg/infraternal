//! Tests private control endpoints and replacement-path trust before any key is exported [217], #154.

#[cfg(target_os = "linux")]
#[path = "restart_deleted_path_review_tests.rs"]
mod deleted_path_review;

use super::*;
use crate::restart_binary::fixture::{
    ChildGuard, Directory, RESTART_TEST_HANG_BOUND as HANG_BOUND, Signed, strip_all,
    stripped_test_image,
};
use std::os::{
    fd::AsRawFd,
    unix::{
        fs::{DirBuilderExt as _, PermissionsExt as _},
        process::CommandExt,
    },
};
use tokio::net::UnixListener;

/// Copy one executable into a private fixture path without inheriting a writable mode.
fn copy_private_image(source: &Path, target: &Path) {
    crate::test_executable::copy(source, target, 0o700);
}

/// Run snapshot-dependent assertions in a compact image, keeping production admission unchanged.
fn run_in_stripped_image(name: &str) -> bool {
    let source = std::env::current_exe().unwrap();
    if std::fs::metadata(&source).unwrap().len() <= crate::restart_image::MAX_IMAGE {
        return false;
    }
    let child = std::process::Command::new(stripped_test_image(&source))
        .args(["--exact", name, "--nocapture"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let output = bounded_output(child, HANG_BOUND, name);
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

/// Sign a stripped byte copy at an owner-only path so admission exercises release verification.
fn copy_signed_private_image(source: &Path, target: &Path) -> Signed {
    let source = stripped_test_image(source);
    let bytes = std::fs::read(source).unwrap();
    Signed::new(target.to_owned(), &bytes)
}

/// Collect a private child with a hang bound, retaining cleanup ownership on every panic.
pub(super) fn bounded_output(
    child: std::process::Child,
    deadline: Duration,
    description: &str,
) -> std::process::Output {
    let mut child = ChildGuard::new(child);
    let until = std::time::Instant::now() + deadline;
    loop {
        if child.process().try_wait().unwrap().is_some() {
            return child.output();
        }
        if std::time::Instant::now() >= until {
            let process_group =
                nix::unistd::Pid::from_raw(i32::try_from(child.process().id()).unwrap());
            let _ = nix::sys::signal::killpg(process_group, nix::sys::signal::Signal::SIGKILL);
            let _ = child.process().kill();
            let output = child.output();
            panic!(
                "{description} exceeded {deadline:?}; status={}\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A client can neither steal nor create the private control endpoint.
#[tokio::test]
async fn private_control_endpoint_cannot_be_stolen_or_created_by_a_client() {
    let directory = Directory::new();
    assert!(request(directory.state(), None, false).await.is_err());
    assert!(!directory.state().join("restart").exists());
    let control = Control::start(directory.state()).unwrap();
    assert_eq!(
        std::fs::metadata(directory.state().join("restart"))
            .unwrap()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(directory.state().join("restart/control.sock"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert!(Control::start(directory.state()).is_err());
    assert!(directory.state().join("restart/control.sock").exists());
    drop(control);
    assert!(!directory.state().join("restart/control.sock").exists());
}

/// A same-user status request reads the CA lock, and an unavailable socket is reported as such.
#[tokio::test]
async fn same_uid_local_status_reads_ca_lock_and_distinguishes_unavailable_socket() {
    let directory = Directory::new();
    assert!(query_ca_status(directory.state()).is_err());

    let mut control = Control::start(directory.state()).unwrap();
    let source: std::sync::Arc<dyn infraternal_server::ca::CaKeySource> =
        std::sync::Arc::new(infraternal_server::ca_memory::MemoryCaSource::unprovisioned(None));
    let server = tokio::spawn(async move { control.requested(Some(&source)).await });
    let state = directory.state().to_owned();
    let status = tokio::task::spawn_blocking(move || query_ca_status(&state))
        .await
        .unwrap()
        .unwrap();
    assert!(status.available);
    assert!(!status.initialized);
    assert_eq!(status.locked, Some(true));
    assert!(!status.clock_healthy);
    assert!(status.roots.is_empty());
    server.abort();
    assert!(server.await.is_err_and(|error| error.is_cancelled()));
}

/// The owner-only Mesh status reports a running server's public-key fingerprint and no secret.
#[tokio::test]
async fn same_uid_mesh_status_reports_only_the_running_servers_public_fingerprint() {
    use std::os::unix::fs::PermissionsExt;

    let directory = Directory::new();
    let mesh = directory.state().join("mesh");
    std::fs::create_dir(&mesh).unwrap();
    std::fs::set_permissions(&mesh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let public_path = mesh.join("mesh-public.json");
    std::fs::write(&public_path, mesh_public_state([7_u8; 32])).unwrap();
    std::fs::set_permissions(&public_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    assert!(query_mesh_fingerprint(directory.state()).is_err());
    let mut control = Control::start(directory.state()).unwrap();
    let source: std::sync::Arc<dyn infraternal_server::ca::CaKeySource> =
        std::sync::Arc::new(infraternal_server::ca_memory::MemoryCaSource::unprovisioned(None));
    let server = tokio::spawn(async move {
        loop {
            let _ = control.requested(Some(&source)).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    });

    let state = directory.state().to_owned();
    let fingerprint = tokio::task::spawn_blocking(move || query_mesh_fingerprint(&state))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fingerprint,
        "SHA256:S7Bvjk46dxXSAdVz0KpCN2LlXavWGiwCJ4+lbMbSlOA",
    );
    server.abort();
    assert!(server.await.is_err_and(|error| error.is_cancelled()));
}

/// Refuse a fingerprint when the legacy runtime state location cannot be resolved.
#[test]
fn mesh_identity_refuses_an_unresolved_runtime_state_path() {
    use std::os::unix::fs::PermissionsExt;

    let directory = Directory::new();
    let mesh = directory.state().join("mesh");
    std::fs::create_dir(&mesh).unwrap();
    std::fs::set_permissions(&mesh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let public_path = mesh.join("mesh-public.json");
    std::fs::write(&public_path, mesh_public_state([7_u8; 32])).unwrap();
    std::fs::set_permissions(&public_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    assert_eq!(
        select_server_mesh_key(
            &mesh,
            Err(io::ErrorKind::PermissionDenied.into()),
            nix::unistd::Uid::effective().as_raw(),
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::PermissionDenied,
    );
}

/// The public identity reader refuses symlinks and hard-link aliases.
#[test]
fn public_mesh_identity_refuses_linked_state_files() {
    use std::os::unix::fs::PermissionsExt;

    let directory = Directory::new();
    let mesh = directory.state().join("mesh");
    std::fs::create_dir(&mesh).unwrap();
    std::fs::set_permissions(&mesh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let public_path = mesh.join("mesh-public.json");
    std::fs::write(&public_path, mesh_public_state([7_u8; 32])).unwrap();
    std::fs::set_permissions(&public_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let alias = mesh.join("mesh-public-alias.json");
    std::fs::hard_link(&public_path, &alias).unwrap();
    assert!(public_mesh_key(&mesh, nix::unistd::Uid::effective().as_raw()).is_err());
    std::fs::remove_file(&alias).unwrap();
    std::fs::remove_file(&public_path).unwrap();
    std::os::unix::fs::symlink(&alias, &public_path).unwrap();
    assert!(public_mesh_key(&mesh, nix::unistd::Uid::effective().as_raw()).is_err());
}

/// Encode the public fields of a saved Mesh state using the node store's current schema.
fn mesh_public_state(local_key: [u8; 32]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "enabled": true,
        "config": { "local_key": local_key },
    }))
    .expect("encode public mesh state")
}

/// The control endpoint accepts a read-only status request frame.
#[tokio::test]
async fn private_control_endpoint_accepts_a_read_only_status_request_frame() {
    let (mut client, mut server) = tokio::net::UnixStream::pair().unwrap();
    client.write_u16(0).await.unwrap();
    client.write_u8(1).await.unwrap();
    assert!(read_request(&mut server, Path::new("/")).await.is_ok());
}

/// Carry an explicit rollback request to the server that owns its replacement image.
#[tokio::test]
async fn rollback_request_sets_the_mesh_handoff_control_bit() {
    let directory = Directory::new();
    let restart_directory = directory.state().join("restart");
    std::fs::create_dir(&restart_directory).unwrap();
    std::fs::set_permissions(&restart_directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket_path = restart_directory.join("control.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let previous = PathBuf::from("/verified/previous");
    let server = async move {
        let (mut peer, _) = listener.accept().await.unwrap();
        let ControlRequest::Restart {
            binary,
            reload,
            rollback,
        } = read_request(&mut peer, Path::new("/")).await.unwrap()
        else {
            panic!("rollback request decoded as a read-only query");
        };
        peer.write_all(b"RESTARTING\n").await.unwrap();
        (binary, reload, rollback)
    };
    let (received, sent) = tokio::time::timeout(HANG_BOUND, async {
        tokio::join!(server, request(directory.state(), Some(&previous), true))
    })
    .await
    .expect("rollback frame must complete");
    assert!(sent.unwrap());
    assert_eq!(received, (previous, false, true));
}

/// Check default-path admission in a compact running image and refuse untrusted paths.
#[tokio::test]
async fn restart_requests_use_the_servers_binary_and_reject_untrusted_paths() {
    if run_in_stripped_image(
        "restart::tests::restart_requests_use_the_servers_binary_and_reject_untrusted_paths",
    ) {
        return;
    }
    let directory = Directory::new();
    let mut control = Control::start(directory.state()).unwrap();
    let (received, requested) = tokio::time::timeout(HANG_BOUND, async {
        tokio::join!(
            control.requested(None),
            request(directory.state(), None, false)
        )
    })
    .await
    .expect("owner restart request deadline");
    assert!(requested.is_ok());
    assert_eq!(
        received.unwrap().binary.path,
        std::env::current_exe().unwrap()
    );
    let alias = directory.0.join("alias");
    std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &alias).unwrap();
    assert!(executable(&alias).is_err());
    let binary = directory.0.join("binary");
    std::fs::write(&binary, b"fixture").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(executable(&binary).is_err());
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(executable(&binary).is_err());
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(executable(&binary).is_err());
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(executable(&binary).is_err());
}

#[tokio::test]
async fn runtime_directory_symlinks_and_public_permissions_are_refused() {
    let directory = Directory::new();
    let external = Directory::new();
    std::os::unix::fs::symlink(&external.0, directory.state().join("restart")).unwrap();
    assert!(Control::start(directory.state()).is_err());
    std::fs::remove_file(directory.state().join("restart")).unwrap();
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(directory.state().join("restart"))
        .unwrap();
    // DirBuilder modes are filtered by umask. Establish the public fixture
    // explicitly without changing the process-global mask of concurrent tests.
    std::fs::set_permissions(
        directory.state().join("restart"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(Control::start(directory.state()).is_err());
}

#[test]
fn private_path_prefix_cannot_authorize_a_parent_directory_escape() {
    let directory = Directory::new();
    let depth = directory
        .0
        .components()
        .filter(|part| matches!(part, std::path::Component::Normal(_)))
        .count();
    let escaped = directory
        .0
        .join(format!("{}usr/bin/true", "../".repeat(depth)));
    assert!(escaped.exists());
    assert!(executable(&escaped).is_err());
}

#[test]
fn replacement_never_exports_to_a_general_purpose_binary() {
    struct Probe(std::sync::atomic::AtomicUsize);
    impl infraternal_server::ca::CaKeySource for Probe {
        fn load(
            &self,
        ) -> Result<infraternal_server::ca::CaMaterial, infraternal_server::ca::CaError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(infraternal_server::ca::CaError)
        }
    }
    let source = Probe(std::sync::atomic::AtomicUsize::new(0));
    assert!(crate::restart_binary::Opened::open(PathBuf::from("/usr/bin/bash")).is_err());
    assert_eq!(
        source.0.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "an unmarked executable must never receive signing material, even as root"
    );
}

/// Check cold rootless replacement and recovery snapshots independently of debug information.
#[test]
fn rootless_even_marked_replacement_is_cold_and_open_fd_pins_the_inode() {
    if run_in_stripped_image(
        "restart::tests::rootless_even_marked_replacement_is_cold_and_open_fd_pins_the_inode",
    ) {
        return;
    }
    if nix::unistd::Uid::effective().is_root() {
        return;
    }
    let directory = Directory::new();
    let binary = directory.0.join("infraternal");
    let signed = copy_signed_private_image(&std::env::current_exe().unwrap(), &binary);
    let opened = signed.open().unwrap();
    assert!(infraternal_server::ca_handoff_binary::capable(&opened.file).unwrap());
    assert!(!opened.warm);
    let original = std::fs::metadata(&binary).unwrap().ino();
    let sealed = opened.file.metadata().unwrap().ino();
    assert_ne!(original, sealed);
    std::fs::rename(&binary, directory.0.join("retained")).unwrap();
    std::fs::copy("/usr/bin/bash", &binary).unwrap();
    assert_eq!(opened.file.metadata().unwrap().ino(), sealed);
    assert_eq!(
        std::fs::metadata(directory.0.join("retained"))
            .unwrap()
            .ino(),
        original
    );
    assert_ne!(std::fs::metadata(&binary).unwrap().ino(), original);
    assert!(Replacement::new(opened, None).unwrap().input.is_none());
}

#[test]
fn root_owned_marked_target_requires_protected_root_parents() {
    if !nix::unistd::Uid::effective().is_root() {
        return; // Explicitly run this test again in the root fixture scope.
    }
    let directory = Directory::new();
    let binary = directory.0.join("infraternal");
    let signed = copy_signed_private_image(&std::env::current_exe().unwrap(), &binary);
    let opened = signed.open().unwrap();
    assert!(opened.warm);
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(!Signed::existing(binary.clone()).open().unwrap().warm);
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy("/usr/bin/bash", &binary).unwrap();
    assert!(Signed::existing(binary).open().is_err());
}

#[test]
fn real_fd_exec_pins_replacement_and_cold_rollback_uses_null_stdin() {
    const NAME: &str =
        "restart::tests::real_fd_exec_pins_replacement_and_cold_rollback_uses_null_stdin";
    if std::env::var_os("INFRATERNAL_RESTART_FD_TEST").is_some() {
        let directory = PathBuf::from(std::env::var_os("INFRATERNAL_RESTART_FD_TEST").unwrap());
        let retained = directory.join("retained");
        if retained.exists() {
            // Execution uses a sealed memfd snapshot, while the renamed source
            // inode remains intact beside the overwritten install pathname.
            let expected_source_inode: u64 =
                std::fs::read_to_string(directory.join("source-inode"))
                    .unwrap()
                    .parse()
                    .unwrap();
            let expected_image_inode: u64 = std::fs::read_to_string(directory.join("image-inode"))
                .unwrap()
                .parse()
                .unwrap();
            assert!(
                std::env::current_exe()
                    .unwrap()
                    .as_os_str()
                    .as_bytes()
                    .starts_with(b"/memfd:"),
                "replacement must execute the sealed image descriptor"
            );
            assert_eq!(
                std::fs::metadata("/proc/self/exe").unwrap().ino(),
                expected_image_inode
            );
            assert_eq!(
                std::fs::metadata(&retained).unwrap().ino(),
                expected_source_inode
            );
            assert_ne!(
                std::fs::metadata(directory.join("candidate"))
                    .unwrap()
                    .ino(),
                expected_source_inode
            );
            assert_eq!(
                std::fs::read_link("/proc/self/fd/0").unwrap(),
                Path::new("/dev/null")
            );
            return;
        }
        let binary = directory.join("candidate");
        let signed = copy_signed_private_image(&std::env::current_exe().unwrap(), &binary);
        let source_inode = std::fs::metadata(&binary).unwrap().ino();
        let opened = signed.open().unwrap();
        std::fs::write(directory.join("source-inode"), source_inode.to_string()).unwrap();
        std::fs::write(
            directory.join("image-inode"),
            opened.file.metadata().unwrap().ino().to_string(),
        )
        .unwrap();
        std::fs::rename(&binary, directory.join("retained")).unwrap();
        assert_eq!(
            std::fs::metadata(directory.join("retained")).unwrap().ino(),
            source_inode
        );
        std::fs::copy("/usr/bin/bash", &binary).unwrap();
        assert_ne!(std::fs::metadata(&binary).unwrap().ino(), source_inode);
        // Keep cleanup with the outer process: successful exec replaces Rust destructors.
        let error = Replacement::new(opened, None).unwrap().exec();
        panic!("fd replacement failed: {}", error.kind());
    }
    let directory = Directory::new();
    let source = stripped_test_image(&std::env::current_exe().unwrap());
    let child = std::process::Command::new(source)
        .args(["--exact", NAME, "--nocapture"])
        .env("INFRATERNAL_RESTART_FD_TEST", &directory.0)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let output = bounded_output(child, HANG_BOUND, NAME);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// Keep control alive after invalid replies and test valid reloads in a compact image.
#[tokio::test]
async fn closed_reply_and_missing_reload_target_do_not_end_restart_control() {
    if run_in_stripped_image(
        "restart::tests::closed_reply_and_missing_reload_target_do_not_end_restart_control",
    ) {
        return;
    }
    let directory = Directory::new();
    let mut control = Control::start(directory.state()).unwrap();
    let path = directory.state().join("restart/control.sock");
    let receive = async {
        let result =
            tokio::time::timeout(Duration::from_millis(200), control.requested(None)).await;
        assert!(
            result.is_err(),
            "EPIPE must be handled in the request loop, without ending serve"
        );
    };
    // Own the path independently of the mutable control borrow.
    let broken = async {
        let mut socket = UnixStream::connect(path).await.unwrap();
        nix::sys::socket::shutdown(socket.as_raw_fd(), nix::sys::socket::Shutdown::Read).unwrap();
        socket.write_u16(1).await.unwrap();
        socket.write_all(b".").await.unwrap();
        socket.shutdown().await.unwrap();
        drop(socket);
    };
    tokio::time::timeout(HANG_BOUND, async { tokio::join!(receive, broken) })
        .await
        .expect("closed reply fixture must finish");
    let (received, requested) = tokio::time::timeout(HANG_BOUND, async {
        tokio::join!(
            control.requested(None),
            request(directory.state(), None, false)
        )
    })
    .await
    .expect("valid request after a closed reply must finish");
    assert!(received.is_ok());
    assert!(!requested.unwrap());
}

/// Reopen a replaced installation path using a compact executable rather than debug sections.
#[test]
fn reload_reopens_install_path_when_the_running_inode_was_replaced() {
    const NAME: &str =
        "restart::tests::reload_reopens_install_path_when_the_running_inode_was_replaced";
    if std::env::var_os("INFRATERNAL_DELETED_BINARY_TEST").is_some() {
        let installed = std::env::current_exe().unwrap();
        // Linux rejects rename-overwrite while the destination is executing.
        // Unlink this name first, then write a new inode while /proc/self/exe
        // continues to pin the running image.
        std::fs::remove_file(&installed).unwrap();
        copy_private_image(Path::new("/proc/self/exe"), &installed);
        assert!(
            std::env::current_exe()
                .unwrap()
                .as_os_str()
                .as_bytes()
                .ends_with(b" (deleted)")
        );
        assert_eq!(current_binary(Path::new("/")).unwrap(), installed);
        return;
    }
    let directory = Directory::new();
    let installed = directory.0.join("installed");
    // Publish a compact image without a write window after publication, even
    // when the build target and the passwd-home fixture are on different disks.
    // The child unlinks only this name, leaving the cargo test image intact.
    crate::test_executable::link_or_copy(
        &stripped_test_image(&std::env::current_exe().unwrap()),
        &installed,
    );
    let child = std::process::Command::new(&installed)
        .args(["--exact", NAME, "--nocapture"])
        .env("INFRATERNAL_DELETED_BINARY_TEST", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let output = bounded_output(child, HANG_BOUND, NAME);
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A default restart asks the receiver to open its current executable only once.
#[tokio::test]
async fn default_restart_opens_the_receiver_target_exactly_once() {
    const NAME: &str = "restart::tests::default_restart_opens_the_receiver_target_exactly_once";
    if std::env::var_os("INFRATERNAL_DEFAULT_RESTART_TEST").is_none() {
        // Admission retains both target and recovery images. Debug information
        // makes those snapshots hundreds of MiB each without testing another
        // invariant; use the same stripped executable as the other exec tests.
        let source = stripped_test_image(&std::env::current_exe().unwrap());
        let child = std::process::Command::new(source)
            .args(["--exact", NAME, "--nocapture"])
            .env("INFRATERNAL_DEFAULT_RESTART_TEST", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let output = bounded_output(child, HANG_BOUND, NAME);
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let directory = Directory::new();
    let mut control = Control::start(directory.state()).unwrap();
    crate::restart_binary::reset_test_opens();
    // A refusal ends the client request while the receiver waits for its next request.
    let (_replacement, _warm) = tokio::time::timeout(HANG_BOUND, async {
        tokio::try_join!(
            control.requested(None),
            request(directory.state(), None, false)
        )
    })
    .await
    .expect("default restart request must finish")
    .expect("default restart request failed");
    assert_eq!(
        crate::restart_binary::test_opens(),
        1,
        "receiver must pin one opened fd, including default-path restart"
    );
}

/// Bound runtime shutdown in an owned compact child with a blocking waiter.
#[test]
fn runtime_shutdown_never_waits_forever_on_a_blocking_waiter() {
    const NAME: &str = "restart::tests::runtime_shutdown_never_waits_forever_on_a_blocking_waiter";
    if std::env::var_os("INFRATERNAL_RUNTIME_BOUND_TEST").is_some() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let entered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = entered.clone();
        runtime.spawn_blocking(move || {
            started.store(true, std::sync::atomic::Ordering::Release);
            let _ = nix::sys::wait::waitpid(pid, None);
        });
        let startup_deadline = std::time::Instant::now() + HANG_BOUND;
        while !entered.load(std::sync::atomic::Ordering::Acquire) {
            assert!(
                std::time::Instant::now() < startup_deadline,
                "blocking waiter did not start before the hang bound"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        shutdown_runtime(runtime);
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
        let _ = child.wait();
        return;
    }
    let mut child =
        std::process::Command::new(stripped_test_image(&std::env::current_exe().unwrap()))
            .args(["--exact", NAME, "--nocapture"])
            .env("INFRATERNAL_RUNTIME_BOUND_TEST", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
    let deadline = std::time::Instant::now() + HANG_BOUND;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        if std::time::Instant::now() >= deadline {
            let _ = nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap()),
                nix::sys::signal::Signal::SIGKILL,
            );
            let _ = child.wait();
            panic!("runtime shutdown waited forever on a blocking waitpid");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn early_hangup_is_queued_until_control_installs_its_handler() {
    const NAME: &str = "restart::tests::early_hangup_is_queued_until_control_installs_its_handler";
    if let Some(state) = std::env::var_os("INFRATERNAL_EARLY_HUP_TEST") {
        queue_reload().unwrap();
        // Direct the signal to this thread: the real image does this before
        // creating any runtime threads, which then inherit the blocked mask.
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGHUP).unwrap();
        let state = PathBuf::from(state);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let mut control = Control::start(&state).unwrap();
            assert!(
                tokio::time::timeout(HANG_BOUND, control.requested(None))
                    .await
                    .unwrap()
                    .is_ok()
            );
        });
        return;
    }
    // Keep cleanup in the parent: a bounded stop cannot run child destructors.
    let directory = Directory::new();
    let child_image = stripped_test_image(&std::env::current_exe().unwrap());
    let child = std::process::Command::new(child_image)
        .args(["--exact", NAME, "--nocapture"])
        .env("INFRATERNAL_EARLY_HUP_TEST", directory.state())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let output = bounded_output(child, HANG_BOUND, NAME);
    assert!(
        output.status.success(),
        "early SIGHUP ended the fresh image: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Record authenticated request metadata from a compact restart fixture.
#[test]
fn restart_request_logs_kernel_peer_target_and_cold_outcome() {
    const NAME: &str = "restart::tests::restart_request_logs_kernel_peer_target_and_cold_outcome";
    if let Some(state) = std::env::var_os("INFRATERNAL_RESTART_LOG_TEST") {
        infraternal_server::configure_logging(false);
        let state = PathBuf::from(state);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let mut control = Control::start(&state).unwrap();
            let (received, sent) =
                tokio::join!(control.requested(None), request(&state, None, false));
            assert!(received.is_ok());
            assert!(!sent.unwrap());
        });
        return;
    }
    // Own both roots through success, child failure, and timeout unwinding.
    let directory = Directory::new();
    let child = std::process::Command::new(stripped_test_image(&std::env::current_exe().unwrap()))
        .args(["--exact", NAME, "--nocapture"])
        .env("INFRATERNAL_RESTART_LOG_TEST", directory.state())
        .env("RUST_LOG", "infraternal=info")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let pid = child.id();
    let output = bounded_output(child, HANG_BOUND, NAME);
    assert!(output.status.success());
    let logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        logs.contains(&format!("request_pid=Some({pid})")),
        "restart log must include authenticated peer PID: {logs}"
    );
    assert!(logs.contains(&format!(
        "request_uid=Some({})",
        nix::unistd::Uid::effective().as_raw()
    )));
    assert!(logs.contains("server_restart_request"));
    assert!(logs.contains("cold"));
    assert!(!logs.contains("seed") && !logs.contains("key_bytes") && !logs.contains("key_length"));
}

/// C source of the closed-stdin probe: it exits 0 only when its standard input
/// is `/dev/null`, observed before any language runtime could repair it.
const STDIN_PROBE_SOURCE: &str = r#"/* Tests null stdin at the actual exec boundary, before runtime repair [217], #154. */
#include <sys/stat.h>
#include <unistd.h>
int main(void) {
    struct stat input, expected;
    return fstat(STDIN_FILENO, &input) != 0 || stat("/dev/null", &expected) != 0
        || input.st_dev != expected.st_dev || input.st_ino != expected.st_ino;
}
"#;

/// Returns the compiled, stripped closed-stdin probe, built once per test
/// process and cached beside the stripped test image.
///
/// The test used to run `cc` and `strip` in each of its two stages. On a busy
/// gate disk a single compile of these ten lines took more than 60 s (#355).
/// The cache key is a hash of the source, so editing the probe rebuilds it.
/// Each stage still signs its own private copy of these bytes.
fn stdin_probe_image() -> PathBuf {
    static BUILDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let cache = crate::restart_binary::fixture::scratch_root().join("restart-test-images");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&cache)
        .unwrap();
    let digest = openssl::sha::sha256(STDIN_PROBE_SOURCE.as_bytes());
    let key = u64::from_be_bytes(digest[..8].try_into().unwrap());
    let image = cache.join(format!("stdin-probe-{key:016x}"));
    let _building = BUILDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if image.exists() {
        return image;
    }
    let work = cache.join(format!(".stdin-probe-{}", uuid::Uuid::new_v4().simple()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&work)
        .unwrap();
    let source = work.join("stdin-probe.c");
    let built = work.join("stdin-probe");
    std::fs::write(&source, STDIN_PROBE_SOURCE).unwrap();
    let compiled = std::process::Command::new("cc")
        .arg(&source)
        .arg("-o")
        .arg(&built)
        .env("TMPDIR", &work)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let compiled = bounded_output(compiled, HANG_BOUND, "native stdin probe compiler");
    assert!(
        compiled.status.success(),
        "native stdin probe compile failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    strip_all(&built);
    // The inherited shared umask may make compiler output group-writable.
    std::fs::set_permissions(&built, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Publish by hard link so no reader ever sees a partial image. The mutex
    // covers this process only: another cold test process sharing this cache
    // can publish first. `link` never replaces, so an existing name is a
    // complete probe built from the same source; reuse it. The private work
    // directory is removed on every path, including a failed link.
    let published = std::fs::hard_link(&built, &image);
    std::fs::remove_dir_all(&work).unwrap();
    match published {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => panic!("could not publish the stdin probe: {error}"),
    }
    image
}

#[test]
fn cold_exec_with_closed_stdin_keeps_the_image_pinned_and_maps_null() {
    const NAME: &str =
        "restart::tests::cold_exec_with_closed_stdin_keeps_the_image_pinned_and_maps_null";
    if let Ok(stage) = std::env::var("INFRATERNAL_CLOSED_STDIN_TEST") {
        let path = PathBuf::from(std::env::var_os("INFRATERNAL_CLOSED_STDIN_BINARY").unwrap());
        let mut opened = if stage == "before" {
            Some(Signed::existing(path.clone()).open().unwrap())
        } else {
            None
        };
        nix::unistd::close(0).unwrap();
        let opened = opened
            .take()
            .unwrap_or_else(|| Signed::existing(path).open().unwrap());
        let error = Replacement::new(opened, None).unwrap().exec();
        panic!(
            "closed stdin must not overwrite the checked executable fd: {}",
            error.kind()
        );
    }
    let mut failures = Vec::new();
    // Each child run has its own hang guard. One budget shared across both
    // stages was a wall-clock bound on the whole test, and a busy disk
    // exhausted it before the second child could start (#355). The probe is
    // compiled once per test process (`stdin_probe_image`).
    for stage in ["before", "after"] {
        let directory = Directory::new();
        let target = directory.0.join("cold-exec-successor");
        // A native probe observes inherited descriptors before the Rust runtime
        // can repair closed standard input and mask the exec boundary failure.
        let probe = std::fs::read(stdin_probe_image()).unwrap();
        let _signed = Signed::new(target.clone(), &probe);
        let child =
            std::process::Command::new(stripped_test_image(&std::env::current_exe().unwrap()))
                .args(["--exact", NAME, "--nocapture"])
                .env("INFRATERNAL_CLOSED_STDIN_TEST", stage)
                .env("INFRATERNAL_CLOSED_STDIN_BINARY", &target)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .unwrap();
        let output = bounded_output(child, HANG_BOUND, NAME);
        if !output.status.success() {
            failures.push(format!(
                "stage={stage}\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Refuse FIFO replacement from a compact child without waiting for a writer.
#[test]
fn reviewer_fifo_replacement_is_refused_without_waiting_for_a_writer() {
    const NAME: &str =
        "restart::tests::reviewer_fifo_replacement_is_refused_without_waiting_for_a_writer";
    if let Some(path) = std::env::var_os("INFRATERNAL_REVIEW_FIFO") {
        let result = crate::restart_binary::Opened::open(PathBuf::from(path));
        assert!(result.is_err(), "a FIFO is not a replacement executable");
        return;
    }
    let directory = Directory::new();
    let fifo = directory.0.join("candidate");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    let mut child =
        std::process::Command::new(stripped_test_image(&std::env::current_exe().unwrap()))
            .args(["--exact", NAME])
            .env("INFRATERNAL_REVIEW_FIFO", &fifo)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
    // A separate process bounds a synchronous open; an async timeout on the
    // same runtime thread cannot fire while that thread waits inside open(2).
    let deadline = std::time::Instant::now() + HANG_BOUND;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "invalid replacement must be refused");
            return;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("FIFO validation waited for a writer beyond the hang bound");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(target_os = "linux")]
#[path = "restart_path_review_tests.rs"]
mod path_review;

/// `server mesh status` on a machine without a server names the folder it checked and says
/// what is wrong in words; a socket nobody answers on is unreachable (exit 5, D303) (#794).
#[test]
fn mesh_status_without_a_server_says_why_in_words() {
    let data = Path::new("/srv/infraternal");
    let (message, details, next, exit) = mesh_status_failure(io::ErrorKind::NotFound, data);
    assert_eq!(
        message,
        "No infraternal server is running with its data in /srv/infraternal."
    );
    assert_eq!(details, "Its control socket is missing.");
    assert!(next.starts_with("Run this on the server machine"), "{next}");
    assert_eq!(exit, Exit::NotFound);
    let (message, _, _, exit) = mesh_status_failure(io::ErrorKind::ConnectionRefused, data);
    assert_eq!(
        message,
        "The infraternal server with its data in /srv/infraternal is not answering."
    );
    assert_eq!(exit, Exit::Unreachable);
    assert_eq!(
        mesh_status_failure(io::ErrorKind::PermissionDenied, data).3,
        Exit::NotAllowed
    );
    for kind in [
        io::ErrorKind::NotFound,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidData,
    ] {
        let (message, details, ..) = mesh_status_failure(kind, data);
        assert!(
            !format!("{message}{details}").contains("Error"),
            "{message} {details}"
        );
    }
}

/// The kernel's name for the open file behind descriptor `fd` of this process, such as
/// `socket:[123]`, or `closed`. Reading the link opens nothing.
#[cfg(target_os = "linux")]
fn descriptor_target(fd: i32) -> String {
    std::fs::read_link(format!("/proc/self/fd/{fd}")).map_or_else(
        |_| "closed".to_owned(),
        |target| target.display().to_string(),
    )
}

/// A warm restart of a socket-activated server keeps its listening sockets (D436, #892).
///
/// The child binds a UDP and then a TCP socket, so the UDP socket sits below the slot its
/// name gets, prints both socket identities and runs the real restart exec
/// (`execute_image`) into a sealed copy of itself with the two as `https` and `remote-udp`.
/// The new image, the same process, prints what it received. The very same sockets must
/// be on descriptors 3 and 4 in name order, `LISTEN_*` must describe them for this process,
/// and no third descriptor may hold a socket: every copy made for the hand-over was
/// close-on-exec.
#[cfg(target_os = "linux")]
#[test]
fn warm_exec_keeps_listener_inodes() {
    use infraternal_shim::listen_fds::Name;
    const NAME: &str = "restart::tests::warm_exec_keeps_listener_inodes";
    const STAGE: &str = "INFRATERNAL_RESTART_LISTENER_TEST";
    if std::env::var_os(STAGE).is_some() {
        if let Some(pid) = std::env::var_os("LISTEN_PID") {
            // The new image: report what the exec handed over.
            let sockets = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
                .filter(|fd| descriptor_target(*fd).starts_with("socket:"))
                .count();
            println!(
                "after pid {} listen_pid {} fds {} names {} fd3 {} fd4 {} sockets {sockets}",
                std::process::id(),
                pid.to_string_lossy(),
                std::env::var("LISTEN_FDS").unwrap_or_default(),
                std::env::var("LISTEN_FDNAMES").unwrap_or_default(),
                descriptor_target(3),
                descriptor_target(4),
            );
            return;
        }
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        println!(
            "before https {} remote-udp {}",
            descriptor_target(tcp.as_raw_fd()),
            descriptor_target(udp.as_raw_fd())
        );
        std::io::stdout().flush().unwrap();
        let listeners = vec![
            (Name::RemoteUdp, std::os::fd::OwnedFd::from(udp)),
            (Name::Https, std::os::fd::OwnedFd::from(tcp)),
        ];
        let running = std::fs::File::open("/proc/self/exe").unwrap();
        let opened = crate::restart_binary::Opened {
            image: crate::restart_image::Image::copy_limit(
                &running,
                Path::new("/"),
                crate::restart_binary::RUNNING_IMAGE_LIMIT,
            )
            .unwrap(),
            path: std::env::current_exe().unwrap(),
            warm: false,
        };
        let error = execute_image(&opened, None, &listeners);
        panic!("listener exec failed: {}", error.kind());
    }
    let source = stripped_test_image(&std::env::current_exe().unwrap());
    let child = std::process::Command::new(source)
        .args(["--exact", NAME, "--nocapture"])
        .env(STAGE, "1")
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let pid = child.id();
    let output = bounded_output(child, HANG_BOUND, NAME);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    let line = |prefix: &str| {
        stdout
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no `{prefix}` line in {stdout}"))
            .to_owned()
    };
    let before = line("before https ");
    let (https, udp) = before.split_once(" remote-udp ").unwrap();
    assert!(
        https.starts_with("socket:") && udp.starts_with("socket:"),
        "{before}"
    );
    assert_eq!(
        line("after "),
        format!(
            "pid {pid} listen_pid {pid} fds 2 names https:remote-udp fd3 {https} fd4 {udp} \
             sockets 2"
        )
    );
}
