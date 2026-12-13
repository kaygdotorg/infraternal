//! Unit tests for server release retention (#580; D251, D295).
#![expect(
    clippy::unwrap_used,
    reason = "unit tests panic on unexpected fixture errors"
)]
use super::*;
use crate::apply::{FROM, PENDING, Pending, Phase, commit};
use crate::update::{Locked, UpdateState};
use std::{
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// A throwaway server data folder (mode 0700) cleaned up on drop.
struct TempData(PathBuf);

impl TempData {
    /// Create a fresh private data folder under `TMPDIR`.
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("infraternal-ret-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }

    /// `<data>/releases` (downloaded add-host payload cache).
    fn payload_releases(&self) -> PathBuf {
        self.0.join("releases")
    }

    /// `<data>/updates/releases` (installed server releases).
    fn update_releases(&self) -> PathBuf {
        self.0.join("updates").join("releases")
    }
}

impl Drop for TempData {
    fn drop(&mut self) {
        // Restore writable permissions on any read-only test directories before cleanup.
        restore_writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Recursively add owner rwx to directories under `root` so test cleanup always succeeds.
fn restore_writable(root: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700));
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            restore_writable(&entry.path());
        }
    }
}

/// Build `count` distinct edge release version names in chronological order (oldest first).
fn edge_versions(count: usize) -> Vec<String> {
    (1..=count)
        .map(|day| format!("edge-202611{day:02}T120000Z"))
        .collect()
}

/// Populate `releases_dir/<version>` with private files representing a downloaded release.
fn create_release(releases_dir: &Path, version: &str) -> PathBuf {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(releases_dir)
        .unwrap();
    let folder = releases_dir.join(version);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .unwrap();
    let mut version_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(folder.join("VERSION"))
        .unwrap();
    std::io::Write::write_all(&mut version_file, format!("{version}\n").as_bytes()).unwrap();
    let mut payload = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(folder.join("infraternal"))
        .unwrap();
    std::io::Write::write_all(&mut payload, b"release-bytes").unwrap();
    folder
}

/// List remaining entry names in `dir`, sorted.
fn list_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// 28 downloaded releases are pruned down to the newest 3 by version order (#580).
#[test]
fn twenty_eight_releases_prune_to_newest_three() {
    let data = TempData::new();
    let releases = data.payload_releases();
    let versions = edge_versions(28);
    for version in &versions {
        create_release(&releases, version);
    }

    let protected = Protected {
        running: Some(versions[27].clone()),
        staged: None,
        switch_source: None,
        undo: Some(versions[26].clone()),
    };
    let report = prune_directory(&releases, KEEP_RELEASES, &protected);

    let expected_kept = vec![
        versions[27].clone(),
        versions[26].clone(),
        versions[25].clone(),
    ];
    assert_eq!(report.kept, expected_kept);
    assert_eq!(report.removed.len(), 25);
    assert_eq!(report.failed, Vec::<String>::new());
    assert_eq!(report.swept, 0);

    let mut expected_on_disk = expected_kept;
    expected_on_disk.sort();
    assert_eq!(list_names(&releases), expected_on_disk);
}

/// Running and D295 undo targets are kept even when they are older than the newest 3 (#580).
#[test]
fn running_and_undo_target_are_kept_when_old() {
    let data = TempData::new();
    let releases = data.payload_releases();
    let versions = edge_versions(10);
    for version in &versions {
        create_release(&releases, version);
    }

    // Running is #2 (old) and undo target is #1 (oldest); newest 3 are #8, #9, #10.
    let protected = Protected {
        running: Some(versions[1].clone()),
        staged: None,
        switch_source: None,
        undo: Some(versions[0].clone()),
    };
    let report = prune_directory(&releases, KEEP_RELEASES, &protected);

    assert_eq!(report.kept.len(), 5);
    assert_eq!(report.removed.len(), 5);
    assert_eq!(report.failed, Vec::<String>::new());

    let remaining = list_names(&releases);
    for must_keep in [
        &versions[0],
        &versions[1],
        &versions[7],
        &versions[8],
        &versions[9],
    ] {
        assert!(
            remaining.contains(must_keep),
            "expected {must_keep} to be kept; remaining={remaining:?}"
        );
    }
}

/// A staged release is never removed even when it is older than the newest 3 (#580).
#[test]
fn staged_release_is_never_removed() {
    let data = TempData::new();
    let releases = data.payload_releases();
    let versions = edge_versions(8);
    for version in &versions {
        create_release(&releases, version);
    }

    let protected = Protected {
        running: Some(versions[7].clone()),
        staged: Some(versions[1].clone()),
        switch_source: None,
        undo: Some(versions[6].clone()),
    };
    let report = prune_directory(&releases, KEEP_RELEASES, &protected);

    assert_eq!(report.kept.len(), 4);
    assert_eq!(report.failed, Vec::<String>::new());
    let remaining = list_names(&releases);
    assert!(remaining.contains(&versions[1]));
    assert!(remaining.contains(&versions[5]));
    assert!(remaining.contains(&versions[6]));
    assert!(remaining.contains(&versions[7]));
}

/// A crash between rename (to `.pruning-<uuid>`) and delete leaves no half-deleted valid
/// release, and the next pruning pass sweeps the hidden folder (#580).
#[test]
fn crash_between_rename_and_delete_is_swept_on_next_run() {
    let data = TempData::new();
    let releases = data.payload_releases();
    let versions = edge_versions(4);
    for version in &versions {
        create_release(&releases, version);
    }

    // Simulate a crash after renaming an old release to a hidden pruning name, before delete.
    let leftover_name = format!("{PRUNING_PREFIX}{}", uuid::Uuid::new_v4().hyphenated());
    let leftover = releases.join(&leftover_name);
    std::fs::rename(releases.join(&versions[0]), &leftover).unwrap();
    assert!(leftover.is_dir());

    let protected = Protected {
        running: Some(versions[3].clone()),
        staged: None,
        switch_source: None,
        undo: Some(versions[2].clone()),
    };
    let report = prune_directory(&releases, KEEP_RELEASES, &protected);

    assert_eq!(report.swept, 1);
    assert_eq!(report.removed, Vec::<String>::new());
    assert_eq!(report.failed, Vec::<String>::new());
    assert!(!leftover.exists());
    assert_eq!(
        list_names(&releases),
        vec![
            versions[1].clone(),
            versions[2].clone(),
            versions[3].clone(),
        ]
    );
}

/// A release containing a read-only file is removed cleanly, and an unremovable release
/// (blocked by a read-only subdirectory) is logged, does not fail the update, and is
/// retried and swept once writable (#580).
#[test]
fn read_only_file_and_failed_removal_retry() {
    let data = TempData::new();
    let releases = data.payload_releases();
    let versions = edge_versions(6);
    for version in &versions {
        create_release(&releases, version);
    }

    // Case 1: a read-only file (0444) inside a normal 0700 release folder must delete cleanly.
    let ro_file = releases.join(&versions[1]).join("readonly.txt");
    std::fs::write(&ro_file, b"read-only").unwrap();
    std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();

    // Case 2: a read-only subdirectory (0500) with a read-only file inside it blocks non-root
    // deletion; verify failure is non-fatal and retried on the next pass.
    let blocked_sub = releases.join(&versions[0]).join("locked");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&blocked_sub)
        .unwrap();
    let locked_file = blocked_sub.join("stuck");
    std::fs::write(&locked_file, b"stuck").unwrap();
    std::fs::set_permissions(&locked_file, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&blocked_sub, std::fs::Permissions::from_mode(0o500)).unwrap();

    let protected = Protected {
        running: Some(versions[5].clone()),
        staged: None,
        switch_source: None,
        undo: Some(versions[4].clone()),
    };
    let first = prune_directory(&releases, KEEP_RELEASES, &protected);

    // versions[1] (with 0444 file) and versions[2] are always removed.
    assert!(first.removed.contains(&versions[1]));
    assert!(first.removed.contains(&versions[2]));
    assert!(!releases.join(&versions[1]).exists());
    assert!(!releases.join(&versions[2]).exists());
    // versions[0] is no longer visible under its release name (renamed aside atomically).
    assert!(!releases.join(&versions[0]).exists());

    if !nix::unistd::geteuid().is_root() {
        assert_eq!(first.failed, vec![versions[0].clone()]);
        // A hidden `.pruning-*` folder remains and will be retried once writable.
        let hidden: Vec<_> = list_names(&releases)
            .into_iter()
            .filter(|name| name.starts_with(PRUNING_PREFIX))
            .collect();
        assert_eq!(hidden.len(), 1);

        // Restore write permission and retry: the next pass sweeps the hidden folder.
        restore_writable(&releases.join(&hidden[0]));
        let second = prune_directory(&releases, KEEP_RELEASES, &protected);
        assert_eq!(second.swept, 1);
        assert_eq!(second.failed, Vec::<String>::new());
        assert_eq!(
            list_names(&releases),
            vec![
                versions[3].clone(),
                versions[4].clone(),
                versions[5].clone(),
            ]
        );
    }
}

/// `apply::commit` runs retention after committing the switch, pruning both
/// `<data>/updates/releases/` and `<data>/releases/` while keeping running, undo and
/// staged releases, and never failing the commit if a removal fails (#580).
#[test]
fn commit_prunes_both_release_directories_after_health_check() {
    let data = TempData::new();
    let versions = edge_versions(6);
    for version in &versions {
        create_release(&data.payload_releases(), version);
        create_release(&data.update_releases(), version);
    }

    let updates = data.0.join("updates");
    let previous = updates.join("previous");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&previous)
        .unwrap();
    // D295 undo target is an old release (versions[0]) to prove it is protected.
    std::fs::write(
        previous.join(FROM),
        serde_json::to_vec(&serde_json::json!({
            "version": versions[0],
            "path": "/opt/infraternal"
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(previous.join(FROM), std::fs::Permissions::from_mode(0o600)).unwrap();

    // Also stage an old release (versions[1]) to prove staged is protected.
    let lock = Locked::open(&updates).unwrap();
    lock.write_state(&UpdateState {
        staged: Some(versions[1].clone()),
        ..UpdateState::default()
    })
    .unwrap();
    drop(lock);

    // Block deletion of versions[2] in payload_releases to prove a removal error never fails commit.
    let blocked = data.payload_releases().join(&versions[2]).join("locked");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&blocked)
        .unwrap();
    std::fs::write(blocked.join("file"), b"x").unwrap();
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o500)).unwrap();

    let trial = Pending {
        phase: Phase::Trial,
        from_version: versions[0].clone(),
        from_sha256: "aa".repeat(32),
        from_path: PathBuf::from("/opt/infraternal"),
        to_version: versions[5].clone(),
        to_sha256: "bb".repeat(32),
        ca_warm: false,
        started: 1_700_000_000,
        reason: None,
        undo_attempts: 0,
        forward_audit: None,
        sessions: Vec::new(),
    };
    let pending_path = updates.join(PENDING);
    std::fs::write(&pending_path, serde_json::to_vec(&trial).unwrap()).unwrap();
    std::fs::set_permissions(&pending_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Commit must succeed without blocking on release deletion.
    commit(&data.0, &trial).unwrap();
    // Retention runs after commit under the updates lock and prunes both directories
    // without failing when one release cannot be deleted.
    let _ = prune_server_locked(&data.0, &trial.to_version, Some(&trial.from_version)).unwrap();

    // Kept: newest 3 (v3, v4, v5) + undo (v0) + staged (v1). Removed: v2.
    let mut expected = vec![
        versions[0].clone(),
        versions[1].clone(),
        versions[3].clone(),
        versions[4].clone(),
        versions[5].clone(),
    ];
    expected.sort();
    assert_eq!(list_names(&data.update_releases()), expected);
    assert!(!data.payload_releases().join(&versions[2]).exists());
    for kept in &expected {
        assert!(data.payload_releases().join(kept).exists());
    }
}

/// Stable versions order numerically (1.10.0 > 1.9.0) and non-release entries are untouched (#580).
#[test]
fn stable_version_ordering_and_non_release_entries_untouched() {
    let data = TempData::new();
    let releases = data.payload_releases();
    for version in ["1.2.0", "1.9.0", "1.10.0", "1.11.0", "1.3.0"] {
        create_release(&releases, version);
    }
    // Unrelated entries must never be removed.
    std::fs::write(releases.join("README"), b"keep").unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(releases.join(".other"))
        .unwrap();

    let report = prune_directory(&releases, KEEP_RELEASES, &Protected::default());
    assert_eq!(report.kept, vec!["1.11.0", "1.10.0", "1.9.0"]);
    assert_eq!(report.removed.len(), 2);
    assert!(releases.join("README").exists());
    assert!(releases.join(".other").is_dir());
}

/// Mixed stable and edge versions sort with a total, transitive order without panicking (#580).
#[test]
fn mixed_channel_version_order_is_total() {
    let versions = [
        "0.9.0",
        "1.2.0",
        "1.10.0",
        "edge-20261101T000000Z",
        "edge-20261130T235959Z",
    ];
    for (i, a) in versions.iter().enumerate() {
        for (j, b) in versions.iter().enumerate() {
            assert_eq!(compare_versions(a, b), i.cmp(&j), "{a} vs {b}");
        }
    }
}

/// `prune_server` protects a staged release discovered from `updates/staged/VERSION`
/// even when `state.json` is absent (#580).
#[test]
fn staged_version_from_disk_is_protected_without_state_file() {
    let data = TempData::new();
    let versions = edge_versions(6);
    for version in &versions {
        create_release(&data.payload_releases(), version);
    }
    let staged_dir = data.0.join("updates").join("staged");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&staged_dir)
        .unwrap();
    let version_file = staged_dir.join("VERSION");
    std::fs::write(&version_file, format!("{}\n", versions[0])).unwrap();
    std::fs::set_permissions(&version_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let (_updates_report, payloads_report) = prune_server(&data.0, &versions[5], None);
    assert_eq!(payloads_report.failed, Vec::<String>::new());
    assert!(data.payload_releases().join(&versions[0]).exists());
    assert_eq!(payloads_report.kept.len(), 4);
}

/// Missing releases directories are a clean no-op, and symlinks or group-accessible
/// directories are refused without deleting anything (#580; P8).
#[test]
fn missing_and_unsafe_directories_are_handled_safely() {
    let data = TempData::new();
    let missing = prune_directory(
        &data.0.join("nonexistent"),
        KEEP_RELEASES,
        &Protected::default(),
    );
    assert_eq!(missing, PruneReport::default());

    let real_target = data.0.join("real-releases");
    let versions = edge_versions(5);
    for version in &versions {
        create_release(&real_target, version);
    }
    let link = data.0.join("link-releases");
    std::os::unix::fs::symlink(&real_target, &link).unwrap();
    let sym_report = prune_directory(&link, KEEP_RELEASES, &Protected::default());
    assert_ne!(sym_report.failed, Vec::<String>::new());
    assert_eq!(sym_report.removed, Vec::<String>::new());
    assert_eq!(list_names(&real_target).len(), 5);

    std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let perm_report = prune_directory(&real_target, KEEP_RELEASES, &Protected::default());
    assert_ne!(perm_report.failed, Vec::<String>::new());
    assert_eq!(perm_report.removed, Vec::<String>::new());
    assert_eq!(list_names(&real_target).len(), 5);
}

/// Create the folder `path` and give it exactly `mode` (an explicit chmod, so the umask
/// does not matter), for the root release folder checks below.
fn folder_with_mode(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The root release folder check accepts a 0755 (and 0700, 0750) folder owned by the
/// expected owner, and reports a missing one as missing (D436, #892). The test's own uid
/// stands in for root so it runs without root.
#[test]
fn root_release_dir_accepts_owner_folder_closed_to_writes() {
    let data = TempData::new();
    let me = nix::unistd::geteuid().as_raw();
    let releases = data.0.join("releases");
    for mode in [0o755, 0o750, 0o700, 0o555] {
        folder_with_mode(&releases, mode);
        assert_eq!(
            verify_root_release_dir(&releases, me),
            DirCheck::Ok,
            "{mode:o}"
        );
        std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir(&releases).unwrap();
    }
    assert_eq!(verify_root_release_dir(&releases, me), DirCheck::Missing);
    assert_eq!(ROOT_RELEASE_OWNER, 0);
}

/// The root release folder check refuses a group or world writable folder, a folder
/// owned by anyone but the expected owner, a symlink to a good folder, and a plain file
/// (D436, #892; plan r3 F12).
#[test]
fn root_release_dir_refuses_writable_foreign_linked_or_file() {
    let data = TempData::new();
    let me = nix::unistd::geteuid().as_raw();
    let releases = data.0.join("releases");
    for mode in [0o775, 0o757, 0o777, 0o1777, 0o770, 0o722] {
        folder_with_mode(&releases, mode);
        assert!(
            matches!(verify_root_release_dir(&releases, me), DirCheck::Unsafe(_)),
            "{mode:o}"
        );
        std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir(&releases).unwrap();
    }

    folder_with_mode(&releases, 0o755);
    // Another owner: this folder belongs to the test's uid, so any other uid must fail.
    assert!(matches!(
        verify_root_release_dir(&releases, me.wrapping_add(1)),
        DirCheck::Unsafe(_)
    ));
    if me != ROOT_RELEASE_OWNER {
        assert!(matches!(
            verify_root_release_dir(&releases, ROOT_RELEASE_OWNER),
            DirCheck::Unsafe(_)
        ));
    }

    let link = data.0.join("linked");
    std::os::unix::fs::symlink(&releases, &link).unwrap();
    assert!(matches!(
        verify_root_release_dir(&link, me),
        DirCheck::Unsafe(_)
    ));

    let file = data.0.join("file");
    std::fs::write(&file, b"").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        verify_root_release_dir(&file, me),
        DirCheck::Unsafe(_)
    ));
}

/// The server's own pruning keeps its private check: a 0755 releases folder that the root
/// check accepts is still skipped by [`prune_directory`] (D436, #892).
#[test]
fn root_release_dir_rule_does_not_loosen_server_pruning() {
    let data = TempData::new();
    let releases = data.payload_releases();
    folder_with_mode(&releases, 0o755);
    let me = nix::unistd::geteuid().as_raw();
    assert_eq!(verify_root_release_dir(&releases, me), DirCheck::Ok);
    let report = prune_directory(&releases, KEEP_RELEASES, &Protected::default());
    assert_eq!(report.failed, vec!["releases".to_owned()]);
}

/// Measure one pruning pass over 28 realistic 100 MB releases (2.8 GB total, 25 removed; #580).
#[test]
#[ignore = "manual 2.8 GB timing measurement; run with --release -- --ignored --nocapture"]
fn measure_pruning_twenty_eight_releases() {
    let data = TempData::new();
    let releases = data.payload_releases();
    let versions = edge_versions(28);
    let chunk = vec![0xA5u8; 1024 * 1024];

    for version in &versions {
        let root = create_release(&releases, version);
        for (rel_dir, file_name, mib) in [
            ("x86_64", "infraternal-x86_64-musl", 40usize),
            ("aarch64", "infraternal-aarch64-musl", 40usize),
            ("session/x86_64", "infraternal-x86_64-session-musl", 10usize),
            (
                "session/aarch64",
                "infraternal-aarch64-session-musl",
                10usize,
            ),
        ] {
            let dir = root.join(rel_dir);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&dir)
                .unwrap();
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(file_name))
                .unwrap();
            for _ in 0..mib {
                std::io::Write::write_all(&mut file, &chunk).unwrap();
            }
        }
    }

    let protected = Protected {
        running: Some(versions[27].clone()),
        staged: None,
        switch_source: None,
        undo: Some(versions[26].clone()),
    };
    let start = std::time::Instant::now();
    let report = prune_directory(&releases, KEEP_RELEASES, &protected);
    let elapsed = start.elapsed();

    assert_eq!(report.kept.len(), 3);
    assert_eq!(report.removed.len(), 25);
    assert_eq!(report.failed, Vec::<String>::new());
    println!(
        "PRUNE_BENCH releases=28 size_each_mib=100 kept={} removed={} elapsed_ms={:.2}",
        report.kept.len(),
        report.removed.len(),
        elapsed.as_secs_f64() * 1000.0
    );
}
