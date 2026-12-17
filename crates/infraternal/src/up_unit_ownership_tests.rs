//! Unit-ownership and safe-to-delete regression tests for Linux `up` (#1075).
//!
//! Covers:
//! - `up_manual::foreign_paths` using `owns_unit` so `up` never loops on `UNKNOWN_AGENT_UNIT`
//! - `Install::restore_replaced_units` using `safe_to_delete` for firewall unit takeover
//! - the `publish` crash window (`nlink == 2` with a recorded `.infraternal-up-*.pending` alias)
//! - `up_uninstall::review_at` / `host` using `owns_unit`
//! - `up_uninstall::remove_at_with_stop_check` refusing to delete binary and data while running

#[cfg(all(feature = "remote", feature = "plugin-server", feature = "plugin-mesh"))]
use super::HOST_FIREWALL_SERVICE;
use super::{
    Created, SERVICE_NAME, cut_off_before_commit, inspect, j218_review, journal, manual, set_aside,
    systemd_unit, uninstall,
};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
};
use uuid::Uuid;

/// `up_manual::foreign_paths` names a same-inode foreign unit so `up` prints the move step,
/// and treats our own unit bytes at a new inode as ours so `up` never loops on
/// `UNKNOWN_AGENT_UNIT` (#1075).
#[test]
fn manual_foreign_paths_names_same_inode_foreign_unit_and_accepts_own_bytes_at_new_inode() {
    let fixture = j218_review::Fixture::new();
    let owner = nix::unistd::geteuid().as_raw();
    cut_off_before_commit(&fixture.0);
    let unit = fixture
        .0
        .join("etc/systemd/system/infraternal-agent.service");

    let before = fs::symlink_metadata(&unit).unwrap();
    fs::write(&unit, b"[Service]\n").unwrap();
    let after = fs::symlink_metadata(&unit).unwrap();
    assert_eq!(
        (before.dev(), before.ino()),
        (after.dev(), after.ino()),
        "the replacement did not keep the recorded inode"
    );

    let recovery = journal::inspect(&fixture.0, owner).unwrap();
    let listing = manual::foreign_paths(&fixture.0, owner, &recovery).unwrap();
    match listing {
        manual::Found::Move(entries) => {
            assert!(
                entries
                    .iter()
                    .any(|item| item == "etc/systemd/system/infraternal-agent.service"),
                "same-inode foreign unit was omitted from manual move paths: {entries:?}"
            );
        }
        manual::Found::Name(text) => {
            panic!("expected manual move paths for foreign unit, got name: {text}")
        }
    }

    // Rewrite with our own bytes at a fresh inode: treated as ours, no UNKNOWN_AGENT_UNIT loop.
    let fresh = fixture.0.join("etc/systemd/system/fresh-agent.service");
    fs::write(&fresh, systemd_unit()).unwrap();
    fs::set_permissions(&fresh, fs::Permissions::from_mode(0o644)).unwrap();
    fs::rename(&fresh, &unit).unwrap();
    let replaced = fs::symlink_metadata(&unit).unwrap();
    assert_ne!(
        (replaced.dev(), replaced.ino()),
        (before.dev(), before.ino()),
        "rename did not install a new inode"
    );
    let rescan = manual::foreign_paths(&fixture.0, owner, &recovery).unwrap();
    match rescan {
        manual::Found::Move(entries) => {
            assert!(
                !entries
                    .iter()
                    .any(|item| item == "etc/systemd/system/infraternal-agent.service"),
                "own unit bytes at a new inode should be treated as ours: {entries:?}"
            );
        }
        manual::Found::Name(text) => {
            panic!("expected no named foreign item after own unit bytes, got name: {text}")
        }
    }
    inspect::installed_services(&fixture.0, owner, &fixture.0.join("systemctl"), &recovery)
        .unwrap();
}

/// `Install::restore_replaced_units` must not delete a foreign firewall unit that kept the
/// recorded inode after taking over a hand-written firewall unit (#1075).
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[cfg(feature = "plugin-mesh")]
#[test]
fn rollback_restore_replaced_firewall_leaves_foreign_unit_in_recorded_inode() {
    use super::{Install, Policy};
    const HAND_UNIT: &[u8] = b"[Service]\nExecStart=/nix/store/test-nftables/bin/nft -f /etc/nftables/infraternal-host.nft\n";
    const STATE_CHANGING: [&str; 8] = [
        "stop",
        "disable",
        "start",
        "restart",
        "kill",
        "mask",
        "daemon-reload",
        "reset-failed",
    ];

    let fixture = crate::restart_binary::fixture::Directory::new();
    let owner = nix::unistd::geteuid().as_raw();
    let unit = fixture
        .0
        .join("etc/systemd/system/infraternal-firewall.service");
    fs::create_dir_all(unit.parent().unwrap()).unwrap();
    fs::write(&unit, HAND_UNIT).unwrap();

    let manager = fixture.0.join("rollback-systemctl");
    let calls = fixture.0.join("calls");
    crate::test_executable::write(
        &manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
            calls.display()
        ),
        0o700,
    );
    let policy = Policy {
        admin_rules: vec!["wt0,10.69.69.0/24,tcp,22".parse().unwrap()],
        ..Policy::default()
    };
    let mut install = Install::begin(&fixture.0, owner, &manager)
        .unwrap()
        .with_host_firewall_policy(policy)
        .unwrap();
    install.journal.register().unwrap();
    install.registered = true;
    install.install_host_firewall().unwrap();
    assert_eq!(
        fs::read(&unit).unwrap(),
        super::super::host_firewall_systemd_unit().as_bytes(),
        "the hand firewall unit was not taken over"
    );
    let _ = fs::remove_file(&calls);

    let before = fs::symlink_metadata(&unit).unwrap();
    fs::write(&unit, b"[Service]\n").unwrap();
    let after = fs::symlink_metadata(&unit).unwrap();
    assert_eq!(
        (before.dev(), before.ino()),
        (after.dev(), after.ino()),
        "the replacement did not keep the recorded inode"
    );

    let err = install.rollback().unwrap_err();
    assert!(
        err.to_string().contains('→'),
        "rollback refusal missing next-step arrow: {err}"
    );
    assert_eq!(fs::read(&unit).unwrap(), b"[Service]\n");
    assert!(fixture.0.join(journal::NAME).exists());
    let logged = fs::read_to_string(&calls).unwrap_or_default();
    for line in logged.lines() {
        let verb = line.split_whitespace().next().unwrap_or_default();
        assert!(
            !STATE_CHANGING.contains(&verb),
            "rollback ran a state-changing {verb} call: {line}"
        );
        assert!(
            line.starts_with("show ") && line.ends_with(&format!(" {HOST_FIREWALL_SERVICE}")),
            "rollback ran an unexpected manager call: {line}"
        );
    }
}

/// A crash between `hard_link` and `remove_file` in `publish` leaves `nlink == 2` with the
/// other link being our recorded `.infraternal-up-*.pending` staging name in the same folder:
/// judged both ours and safe to delete, while any unrelated hard link is not safe (#1075).
#[test]
fn publish_crash_nlink_two_with_recorded_staging_is_ours_and_safe_to_delete() {
    let dir = std::env::temp_dir().join(format!("pc-{}", Uuid::new_v4().simple()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    let staging = dir.join(".infraternal-up-crash.pending");
    let destination = dir.join(SERVICE_NAME);
    fs::write(&staging, systemd_unit()).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o644)).unwrap();
    fs::hard_link(&staging, &destination).unwrap();
    let meta = fs::symlink_metadata(&destination).unwrap();
    assert_eq!(meta.nlink(), 2);
    let identity = (meta.dev(), meta.ino());
    let created = [
        Created {
            path: staging.clone(),
            identity,
            enrollment: false,
        },
        Created {
            path: destination.clone(),
            identity,
            enrollment: false,
        },
    ];

    assert!(set_aside::owns_unit(
        &destination,
        owner,
        set_aside::ManagedUnit::Agent
    ));
    assert!(set_aside::safe_to_delete(
        &destination,
        &created,
        owner,
        set_aside::ManagedUnit::Agent
    ));

    // Replacing the staging link with an unrelated hard link makes it unsafe to delete.
    fs::remove_file(&staging).unwrap();
    let backup_link = dir.join("backup.service");
    fs::hard_link(&destination, &backup_link).unwrap();
    assert!(set_aside::owns_unit(
        &destination,
        owner,
        set_aside::ManagedUnit::Agent
    ));
    assert!(!set_aside::safe_to_delete(
        &destination,
        &created,
        owner,
        set_aside::ManagedUnit::Agent
    ));

    fs::remove_dir_all(&dir).unwrap();
}

/// `up_uninstall::review_at` omits a same-inode foreign firewall unit and a restored agent
/// unit that delete would leave, and `up_uninstall::host` names the cause with a next step (#1075).
#[test]
fn uninstall_review_and_host_use_unit_ownership_proof() {
    let root = std::env::temp_dir().join(format!("urh-{}", Uuid::new_v4().simple()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    let host_id = Uuid::new_v4();
    uninstall::tests::installed(&root, owner, host_id);

    let firewall_unit = root.join("etc/systemd/system/infraternal-firewall.service");
    let fw_before = fs::symlink_metadata(&firewall_unit).unwrap();
    fs::write(&firewall_unit, b"[Service]\n").unwrap();
    let fw_after = fs::symlink_metadata(&firewall_unit).unwrap();
    assert_eq!(
        (fw_before.dev(), fw_before.ino()),
        (fw_after.dev(), fw_after.ino())
    );
    let review = uninstall::review_at(&root, owner, owner).unwrap();
    assert!(
        !review.paths.contains(&firewall_unit),
        "review listed a foreign firewall unit in the recorded inode"
    );

    // Restore the agent unit with our own bytes at a new inode and an extra non-staging hard
    // link: review uses safe_to_delete, so it does not list a unit delete would leave.
    let agent_unit = root.join("etc/systemd/system/infraternal-agent.service");
    let earlier = root.join("earlier-agent.service");
    fs::rename(&agent_unit, &earlier).unwrap();
    let fresh = root.join("fresh-agent.service");
    fs::write(&fresh, systemd_unit()).unwrap();
    fs::set_permissions(&fresh, fs::Permissions::from_mode(0o644)).unwrap();
    fs::rename(&fresh, &agent_unit).unwrap();
    let backup_link = root.join("agent-unit-backup.service");
    fs::hard_link(&agent_unit, &backup_link).unwrap();
    assert_eq!(fs::symlink_metadata(&agent_unit).unwrap().nlink(), 2);
    let rescanned = uninstall::review_at(&root, owner, owner).unwrap();
    assert!(
        !rescanned.paths.contains(&agent_unit),
        "review listed an agent unit that remove would leave"
    );

    let ag_before = fs::symlink_metadata(&agent_unit).unwrap();
    fs::write(&agent_unit, b"[Service]\n").unwrap();
    let ag_after = fs::symlink_metadata(&agent_unit).unwrap();
    assert_eq!(
        (ag_before.dev(), ag_before.ino()),
        (ag_after.dev(), ag_after.ino())
    );
    let state = journal::inspect(&root, owner).unwrap();
    let err = uninstall::host(&root, owner, &state).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    let message = err.to_string();
    assert!(
        message.contains(&agent_unit.display().to_string()),
        "host refusal did not name the unit: {message}"
    );
    assert!(
        message.contains("not the infraternal-agent.service unit"),
        "host refusal did not say why the unit failed: {message}"
    );
    assert!(
        message.contains('→') && message.contains("infraternal uninstall --agent --system"),
        "host refusal missing next-step arrow or command: {message}"
    );
    assert!(
        !message.contains("remove it by hand"),
        "host refusal sent the person to remove files by hand: {message}"
    );
    fs::remove_dir_all(&root).unwrap();
}

/// A changed data folder has its own host refusal naming that folder and a restore step (#1075).
#[test]
fn uninstall_host_names_changed_data_folder_and_next_step() {
    let root = std::env::temp_dir().join(format!("uhd-{}", Uuid::new_v4().simple()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    uninstall::tests::installed(&root, owner, Uuid::new_v4());
    let data = root.join("var/lib/infraternal/agent");
    let earlier = root.join("earlier-data-folder");
    fs::rename(&data, &earlier).unwrap();
    fs::create_dir(&data).unwrap();
    fs::write(data.join("keep"), b"replacement data").unwrap();
    let state = journal::inspect(&root, owner).unwrap();
    let err = uninstall::host(&root, owner, &state).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    let message = err.to_string();
    assert!(
        message.contains(&data.display().to_string()),
        "host refusal did not name the data folder: {message}"
    );
    assert!(
        !message.contains("infraternal-agent.service"),
        "data refusal also named the unit: {message}"
    );
    assert!(
        message.contains('→') && message.contains("infraternal uninstall --agent --system"),
        "data refusal missing next-step arrow or command: {message}"
    );
    assert!(
        !message.contains("remove it by hand"),
        "data refusal sent the person to remove files by hand: {message}"
    );
    fs::remove_dir_all(&root).unwrap();
}

/// Rollback tolerates only `DirectoryNotEmpty`: our own unremovable file or folder still errors
/// and keeps the journal (#1075).
#[test]
fn rollback_reports_errors_for_unremovable_own_files_and_folders() {
    use super::Install;
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let owner = nix::unistd::geteuid().as_raw();
    let fixture = j218_review::Fixture::new();
    let manager = fixture.0.join("systemctl");
    crate::test_executable::write(&manager, "#!/bin/sh\nexit 0\n", 0o700);
    let mut install = Install::begin(&fixture.0, owner, &manager).unwrap();
    let folder = fixture.0.join("var/lib/infraternal/bin");
    // The journal accepts ownership records only for installation destinations, so use the
    // binary path this folder is recorded to hold as our own file.
    let own_file = folder.join("infraternal");
    fs::write(&own_file, b"ours").unwrap();
    let metadata = fs::symlink_metadata(&own_file).unwrap();
    install.record(own_file.clone(), &metadata, false).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    let result = install.rollback();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    let error = result.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        own_file.is_file(),
        "rollback removed our own file after its delete failed"
    );
    assert!(
        super::has_install_records(&fixture.0).unwrap(),
        "rollback cleared the journal after a partial rollback"
    );
    drop(install);

    // A recorded folder removal failing with another kind is an error too; only
    // DirectoryNotEmpty is tolerated.
    let fixture = j218_review::Fixture::new();
    let manager = fixture.0.join("systemctl");
    crate::test_executable::write(&manager, "#!/bin/sh\nexit 0\n", 0o700);
    let mut install = Install::begin(&fixture.0, owner, &manager).unwrap();
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o500)).unwrap();
    let result = install.rollback();
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    let error = result.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        super::has_install_records(&fixture.0).unwrap(),
        "rollback cleared the journal after a failed folder delete"
    );
    drop(install);
}

/// When the agent unit fails the ownership proof during uninstall and the service is still
/// running, uninstall must refuse to delete the binary and data (keys) (#1075).
#[test]
fn uninstall_refuses_to_delete_binary_and_data_when_unit_fails_proof_and_service_runs() {
    let root = std::env::temp_dir().join(format!("urs-{}", Uuid::new_v4().simple()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    let host_id = Uuid::new_v4();
    uninstall::tests::installed(&root, owner, host_id);

    let journal_meta = fs::symlink_metadata(root.join(journal::NAME)).unwrap();
    let anchor = format!("{}:{}", journal_meta.dev(), journal_meta.ino());
    // Interrupt at agent-stop so the journal records Uninstalling(host_id).
    let interrupted = uninstall::remove_at_with_stop_check(
        &root,
        owner,
        host_id,
        false,
        &anchor,
        |args| match args {
            ["stop", SERVICE_NAME] => Err(io::ErrorKind::Interrupted.into()),
            _ => Ok(()),
        },
        || Ok(true),
        |_, _| Ok((Vec::new(), false)),
    )
    .unwrap_err();
    assert_eq!(interrupted.kind(), io::ErrorKind::Interrupted);

    // Remove the agent unit so owns_unit fails on resume while the service is still running.
    let agent_unit = root.join("etc/systemd/system/infraternal-agent.service");
    fs::remove_file(&agent_unit).unwrap();

    let calls = std::cell::RefCell::new(Vec::<String>::new());
    let err = uninstall::remove_at_with_stop_check(
        &root,
        owner,
        host_id,
        false,
        &anchor,
        |args| {
            calls.borrow_mut().push(args.join(" "));
            Ok(())
        },
        || Ok(false),
        |_, _| Ok((Vec::new(), false)),
    )
    .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    let message = err.to_string();
    assert!(
        message.contains("missing") && !message.contains("unmodified"),
        "uninstall stop refusal did not say the unit is missing: {message}"
    );
    assert!(
        message.contains('→') && message.contains("infraternal uninstall --agent --system"),
        "uninstall stop refusal missing next-step arrow or command: {message}"
    );
    let logged = calls.into_inner();
    assert!(
        !logged
            .iter()
            .any(|call| call == &format!("stop {SERVICE_NAME}")),
        "uninstall stopped the service when the unit failed the proof: {logged:?}"
    );
    assert!(
        root.join("var/lib/infraternal/bin/infraternal").is_file(),
        "binary was deleted while the service was still running"
    );
    assert!(
        root.join("var/lib/infraternal/agent/identity.json")
            .is_file(),
        "data/keys were deleted while the service was still running"
    );
    fs::remove_dir_all(&root).unwrap();
}

/// Rollback must check `service_stopped` before deleting the binary or enrollment folder
/// even when the recorded agent unit was replaced at a new inode or deleted (#1075).
#[test]
fn rollback_keeps_binary_data_and_journal_when_agent_unit_is_renamed_or_deleted_while_running() {
    use super::Install;

    let owner = nix::unistd::geteuid().as_raw();
    for renamed in [true, false] {
        let fixture = j218_review::Fixture::new();
        let calls = fixture.0.join("calls");
        let answer = fixture.0.join("show-answer");
        let manager = fixture.0.join("rollback-systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
                calls.display(),
                answer.display()
            ),
            0o700,
        );
        let source = fixture.0.join("test-binary");
        fs::write(&source, b"fixture executable").unwrap();
        let mut install = Install::begin(&fixture.0, owner, &manager).unwrap();
        let image = install.stage_image(&source).unwrap().copy().unwrap();
        install.activate_copied_in(image, None).unwrap_err();
        let _ = fs::remove_file(&calls);

        let unit = fixture
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        if renamed {
            let replacement = fixture.0.join("etc/systemd/system/replacement.service");
            fs::write(&replacement, b"[Service]\n").unwrap();
            fs::rename(&replacement, &unit).unwrap();
        } else {
            fs::remove_file(&unit).unwrap();
        }

        fs::write(&answer, "ActiveState=active\nMainPID=4242\n").unwrap();
        let err = install.rollback().unwrap_err();
        assert!(
            err.to_string().contains('→'),
            "rollback refusal missing next-step arrow: {err}"
        );
        let logged = fs::read_to_string(&calls).unwrap_or_default();
        assert!(
            !logged.contains(&format!("stop {SERVICE_NAME}")),
            "rollback stopped a foreign or missing unit: {logged}"
        );
        assert!(
            fixture
                .0
                .join("var/lib/infraternal/bin/infraternal")
                .is_file(),
            "rollback deleted the binary while the service was still running"
        );
        assert!(
            fixture.0.join("var/lib/infraternal/agent").is_dir(),
            "rollback deleted the enrollment folder while the service was still running"
        );
        assert!(fixture.0.join(journal::NAME).exists());
        if renamed {
            assert_eq!(fs::read(&unit).unwrap(), b"[Service]\n");
        }
        drop(install);
        assert!(fixture.0.join(journal::NAME).exists());
    }
}

/// When the recorded agent unit is missing or changed and `systemctl show` cannot be read,
/// rollback keeps all files and the journal; when the unit was deleted and the service is
/// shown stopped, rollback removes the binary and enrollment folder and clears the journal
/// (#1075).
#[test]
fn rollback_handles_unreadable_service_state_and_stopped_deleted_unit() {
    use super::Install;

    let owner = nix::unistd::geteuid().as_raw();

    // Case 1: service state unreadable (missing MainPID) -> refusal, files and journal kept.
    let unreadable = j218_review::Fixture::new();
    let calls = unreadable.0.join("calls");
    let answer = unreadable.0.join("show-answer");
    let manager = unreadable.0.join("rollback-systemctl");
    crate::test_executable::write(
        &manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
            calls.display(),
            answer.display()
        ),
        0o700,
    );
    let source = unreadable.0.join("test-binary");
    fs::write(&source, b"fixture executable").unwrap();
    let mut install = Install::begin(&unreadable.0, owner, &manager).unwrap();
    let image = install.stage_image(&source).unwrap().copy().unwrap();
    install.activate_copied_in(image, None).unwrap_err();
    let unit = unreadable
        .0
        .join("etc/systemd/system/infraternal-agent.service");
    fs::remove_file(&unit).unwrap();
    fs::write(&answer, "ActiveState=active\n").unwrap();
    let err = install.rollback().unwrap_err();
    assert!(
        err.to_string().contains("could not confirm") && err.to_string().contains('→'),
        "unreadable state refusal missing confirmation text or next-step arrow: {err}"
    );
    assert!(
        unreadable
            .0
            .join("var/lib/infraternal/bin/infraternal")
            .is_file()
    );
    assert!(unreadable.0.join("var/lib/infraternal/agent").is_dir());
    assert!(super::has_install_records(&unreadable.0).unwrap());
    drop(install);
    assert!(super::has_install_records(&unreadable.0).unwrap());

    // Case 2: unit deleted, service shown stopped -> rollback removes binary/agent and clears journal.
    let stopped = j218_review::Fixture::new();
    let stopped_calls = stopped.0.join("calls");
    let stopped_answer = stopped.0.join("show-answer");
    let stopped_manager = stopped.0.join("rollback-systemctl");
    crate::test_executable::write(
        &stopped_manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
            stopped_calls.display(),
            stopped_answer.display()
        ),
        0o700,
    );
    let stopped_source = stopped.0.join("test-binary");
    fs::write(&stopped_source, b"fixture executable").unwrap();
    let mut stopped_install = Install::begin(&stopped.0, owner, &stopped_manager).unwrap();
    let stopped_image = stopped_install
        .stage_image(&stopped_source)
        .unwrap()
        .copy()
        .unwrap();
    stopped_install
        .activate_copied_in(stopped_image, None)
        .unwrap_err();
    fs::remove_file(
        stopped
            .0
            .join("etc/systemd/system/infraternal-agent.service"),
    )
    .unwrap();
    fs::write(&stopped_answer, "ActiveState=inactive\nMainPID=0\n").unwrap();
    stopped_install.rollback().unwrap();
    assert!(
        !stopped
            .0
            .join("var/lib/infraternal/bin/infraternal")
            .exists()
    );
    assert!(!stopped.0.join("var/lib/infraternal/agent").exists());
    assert!(!super::has_install_records(&stopped.0).unwrap());
}

/// A failed `daemon-reload` during rollback returns one plain refusal with a `→` next-step
/// line through `Drop::drop`, and a second `drop_message()` emits nothing (#1075).
#[test]
fn daemon_reload_refusal_is_returned_once_with_next_step() {
    use super::Install;

    let fixture = j218_review::Fixture::new();
    let owner = nix::unistd::geteuid().as_raw();
    let manager = fixture.0.join("reload-fail-systemctl");
    crate::test_executable::write(
        &manager,
        "#!/bin/sh\n[ \"$1\" = daemon-reload ] && exit 1\nexit 0\n",
        0o700,
    );
    let mut install = Install::begin(&fixture.0, owner, &manager).unwrap();
    install.journal.register().unwrap();
    install.registered = true;

    let first = install
        .drop_message()
        .expect("expected daemon-reload refusal");
    assert_eq!(first.matches("didn't reload").count(), 1, "{first}");
    assert!(first.contains('→'), "missing next-step arrow: {first}");
    assert!(
        install.drop_message().is_none(),
        "held install printed a second drop message"
    );
    assert!(super::has_install_records(&fixture.0).unwrap());
}
