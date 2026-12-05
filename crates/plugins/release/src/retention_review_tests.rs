//! Break-it review tests for server release retention (J1523; #580, D414, D295).
#![expect(
    clippy::unwrap_used,
    reason = "unit tests panic on unexpected fixture errors"
)]
use super::*;
use crate::apply::{DATABASE, FROM, PENDING, Pending, Phase, begin_manual_rollback, commit};
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// A private throwaway data folder, removed on drop.
struct Data(PathBuf);

impl Data {
    /// Create a fresh 0700 data folder under `TMPDIR`.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("rr-{}", uuid::Uuid::new_v4().simple()));
        mkdir(&path);
        Self(path)
    }

    /// `<data>/releases`, the add-host payload cache.
    fn payloads(&self) -> PathBuf {
        self.0.join("releases")
    }

    /// `<data>/updates`.
    fn updates(&self) -> PathBuf {
        self.0.join("updates")
    }

    /// `<data>/updates/releases`, the installed server releases.
    fn installed(&self) -> PathBuf {
        self.updates().join("releases")
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Create `path` (and parents) as 0700 folders.
fn mkdir(path: &Path) {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)
        .unwrap();
}

/// Write a private 0600 file.
fn private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Create a release folder holding one file.
fn release(dir: &Path, version: &str) {
    mkdir(&dir.join(version));
    private(&dir.join(version).join("infraternal"), b"bytes");
}

/// Sorted entry names of `dir`.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// `count` edge versions, oldest first.
fn edges(count: usize) -> Vec<String> {
    (1..=count)
        .map(|day| format!("edge-202611{day:02}T120000Z"))
        .collect()
}

/// Write `previous/from.json` naming `version`.
fn from_record(data: &Data, version: &str) {
    mkdir(&data.updates().join("previous"));
    private(
        &data.updates().join("previous").join(FROM),
        serde_json::to_vec(&serde_json::json!({"version": version, "path": "/opt/i"}))
            .unwrap()
            .as_slice(),
    );
}

/// A trial marker from `from` to `to`, written to disk and returned.
fn trial(data: &Data, from: &str, to: &str) -> Pending {
    mkdir(&data.updates());
    let pending = Pending {
        phase: Phase::Trial,
        from_version: from.into(),
        from_sha256: "aa".repeat(32),
        from_path: PathBuf::from("/opt/i"),
        to_version: to.into(),
        to_sha256: "bb".repeat(32),
        ca_warm: false,
        started: 1,
        reason: None,
        undo_attempts: 0,
        forward_audit: None,
        sessions: Vec::new(),
    };
    private(
        &data.updates().join(PENDING),
        &serde_json::to_vec(&pending).unwrap(),
    );
    pending
}

/// The two undo records disagree: `from.json` names one release, the committed trial
/// another. Neither may be deleted, because retention cannot know which is right (J1523 P3-3).
#[test]
fn finding_a_disagreeing_undo_record_still_protects_the_switch_source() {
    let data = Data::new();
    let v = edges(8);
    for version in &v {
        release(&data.payloads(), version);
    }
    from_record(&data, &v[0]);
    let _ = prune_server(&data.0, &v[7], Some(&v[1]));
    let left = names(&data.payloads());
    assert!(left.contains(&v[0]), "from.json target removed: {left:?}");
    assert!(left.contains(&v[1]), "switch source removed: {left:?}");
}

/// A plain file or a link that happens to carry a release name is not a downloaded
/// release, so it must not push a real release out of the newest three (J1523 P3-4).
#[test]
fn finding_a_stray_file_or_link_takes_no_keep_slot() {
    let data = Data::new();
    let v = edges(4);
    for version in &v {
        release(&data.payloads(), version);
    }
    private(&data.payloads().join("edge-20261220T000000Z"), b"stray");
    std::os::unix::fs::symlink(
        "/nonexistent",
        data.payloads().join("edge-20261221T000000Z"),
    )
    .unwrap();
    let report = prune_directory(&data.payloads(), KEEP_RELEASES, &Protected::default());
    for kept in &v[1..] {
        assert!(
            data.payloads().join(kept).is_dir(),
            "real release {kept} removed; report={report:?}"
        );
    }
}

/// A trial must not wait for old releases to be deleted: `commit` is what opens the
/// server to terminals, so `commit` must return before old releases are unlinked (J1523 P2-1).
#[test]
fn finding_commit_returns_before_old_releases_are_unlinked() {
    let data = Data::new();
    let v = edges(8);
    for version in &v {
        release(&data.payloads(), version);
        release(&data.installed(), version);
    }
    from_record(&data, &v[6]);
    let pending = trial(&data, &v[6], &v[7]);
    // Many files make deletion take far longer than the pointer move.
    for index in 0..20_000 {
        private(&data.payloads().join(&v[0]).join(format!("f{index}")), b"x");
    }
    let started = std::time::Instant::now();
    commit(&data.0, &pending).unwrap();
    let elapsed = started.elapsed();
    println!(
        "COMMIT_20000_FILES elapsed_ms={:.1}",
        elapsed.as_secs_f64() * 1000.0
    );
    assert!(
        data.payloads().join(&v[0]).exists()
            || names(&data.payloads())
                .iter()
                .any(|name| name.starts_with(PRUNING_PREFIX)),
        "commit deleted the old release before returning ({elapsed:?})"
    );
}

// ---------------------------------------------------------------- safety & mutation tests (P2-2)

/// Every state file corrupt: the running release and the trial's source both stay,
/// even when they are the two oldest.
#[test]
fn corrupt_state_files_keep_running_and_switch_source() {
    let data = Data::new();
    let v = edges(8);
    for version in &v {
        release(&data.payloads(), version);
        release(&data.installed(), version);
    }
    mkdir(&data.updates().join("previous"));
    mkdir(&data.updates().join("staged"));
    private(&data.updates().join("state.json"), b"{not json");
    private(&data.updates().join("previous").join(FROM), b"\0\0\0");
    private(&data.updates().join("staged").join("VERSION"), b"../../etc");
    let (installed, payloads) = prune_server(&data.0, &v[0], Some(&v[1]));
    assert_eq!(installed.failed, Vec::<String>::new());
    assert_eq!(payloads.failed, Vec::<String>::new());
    for dir in [data.payloads(), data.installed()] {
        assert_eq!(
            names(&dir),
            vec![
                v[0].clone(),
                v[1].clone(),
                v[5].clone(),
                v[6].clone(),
                v[7].clone()
            ]
        );
    }
    assert!(data.updates().join("staged").join("VERSION").exists());
}

/// No state files and no hint: an old running release still survives `prune_server` (P2-2).
#[test]
fn missing_state_files_keep_an_old_running_release() {
    let data = Data::new();
    let v = edges(8);
    for version in &v {
        release(&data.installed(), version);
    }
    let _ = prune_server(&data.0, &v[0], None);
    assert_eq!(
        names(&data.installed()),
        vec![v[0].clone(), v[5].clone(), v[6].clone(), v[7].clone()]
    );
}

/// When `from.json` is absent, the trial undo hint alone still protects the old release (P2-2).
#[test]
fn undo_hint_alone_protects_old_release_when_from_json_is_absent() {
    let data = Data::new();
    let v = edges(8);
    for version in &v {
        release(&data.payloads(), version);
    }
    let _ = prune_server(&data.0, &v[7], Some(&v[0]));
    assert_eq!(
        names(&data.payloads()),
        vec![v[0].clone(), v[5].clone(), v[6].clone(), v[7].clone()]
    );
}

/// When the trial undo hint is `None`, `previous/from.json` alone still protects the undo target (P2-2).
#[test]
fn from_json_alone_protects_old_release_when_hint_is_none() {
    let data = Data::new();
    let v = edges(8);
    for version in &v {
        release(&data.payloads(), version);
    }
    from_record(&data, &v[0]);
    let _ = prune_server(&data.0, &v[7], None);
    assert_eq!(
        names(&data.payloads()),
        vec![v[0].clone(), v[5].clone(), v[6].clone(), v[7].clone()]
    );
}

/// Links named like a release, links named like a pruning folder and links inside a
/// removed release are all unlinked without touching what they point at.
#[test]
fn links_never_lead_deletion_outside_the_releases_folder() {
    let data = Data::new();
    let outside = data.0.join("outside");
    mkdir(&outside);
    private(&outside.join("keep"), b"keep");
    let v = edges(5);
    for version in &v[1..] {
        release(&data.payloads(), version);
    }
    std::os::unix::fs::symlink(&outside, data.payloads().join(&v[0])).unwrap();
    std::os::unix::fs::symlink(&outside, data.payloads().join(&v[1]).join("inner")).unwrap();
    std::os::unix::fs::symlink(
        &outside,
        data.payloads().join(format!(
            "{PRUNING_PREFIX}{}",
            uuid::Uuid::new_v4().hyphenated()
        )),
    )
    .unwrap();
    let report = prune_directory(&data.payloads(), KEEP_RELEASES, &Protected::default());
    assert_eq!(report.swept, 1);
    assert_eq!(report.removed.len(), 2);
    assert!(outside.join("keep").exists());
    assert_eq!(names(&data.payloads()), v[2..].to_vec());
}

/// Only the exact `.pruning-<lower-case hyphenated uuid>` shape is swept (P2-2).
#[test]
fn only_canonical_pruning_names_are_swept() {
    let data = Data::new();
    mkdir(&data.payloads());
    let id = uuid::Uuid::new_v4();
    let others = [
        ".pruning-".to_owned(),
        ".pruning-foo".to_owned(),
        format!(".pruning-{}", id.hyphenated().to_string().to_uppercase()),
        format!(".pruning-{}", id.simple()),
        format!(".pruning-{}.bak", id.hyphenated()),
        format!("pruning-{}", id.hyphenated()),
        format!("download-{}", id.hyphenated()),
    ];
    for name in &others {
        mkdir(&data.payloads().join(name));
    }
    let report = prune_directory(&data.payloads(), KEEP_RELEASES, &Protected::default());
    assert_eq!(report.swept, 0);
    assert_eq!(names(&data.payloads()).len(), others.len());
}

/// Both owner checks (releases directory owner and entry owner) refuse foreign-owned paths (P2-2).
#[test]
fn owner_checks_refuse_foreign_directory_and_foreign_entries() {
    let data = Data::new();
    let v = edges(5);
    for version in &v {
        release(&data.payloads(), version);
    }
    let leftover = format!("{PRUNING_PREFIX}{}", uuid::Uuid::new_v4().hyphenated());
    mkdir(&data.payloads().join(&leftover));

    let own_uid = nix::unistd::geteuid().as_raw();
    let foreign_uid = own_uid.wrapping_add(1);

    // 1. Directory owner mismatch: nothing is swept or removed.
    let dir_report = prune_directory_with(
        &data.payloads(),
        KEEP_RELEASES,
        &Protected::default(),
        &mut PruneOps {
            dir_uid: foreign_uid,
            entry_uid: own_uid,
            sync: &mut sync_dir,
        },
    );
    assert_ne!(dir_report.failed, Vec::<String>::new());
    assert_eq!(dir_report.swept, 0);
    assert_eq!(dir_report.removed, Vec::<String>::new());
    assert!(data.payloads().join(&leftover).is_dir());
    assert_eq!(names(&data.payloads()).len(), 6);

    // 2. Entry owner mismatch: leftover sweep and release deletion both fail safely.
    let entry_report = prune_directory_with(
        &data.payloads(),
        KEEP_RELEASES,
        &Protected::default(),
        &mut PruneOps {
            dir_uid: own_uid,
            entry_uid: foreign_uid,
            sync: &mut sync_dir,
        },
    );
    assert_eq!(entry_report.swept, 0);
    assert_eq!(entry_report.removed, Vec::<String>::new());
    assert!(entry_report.failed.contains(&leftover));
    assert!(entry_report.failed.contains(&v[0]));
    assert!(entry_report.failed.contains(&v[1]));
    assert!(data.payloads().join(&leftover).is_dir());
    // Owner check runs before the rename, so foreign-owned folders keep their original
    // names and are never left hidden under `.pruning-*` (P3-5).
    assert!(data.payloads().join(&v[0]).is_dir());
    assert!(data.payloads().join(&v[1]).is_dir());
}

/// The parent folder is flushed after renaming to `.pruning-<uuid>` and before deleting (P2-2).
#[test]
fn folder_flush_runs_between_rename_and_delete() {
    let data = Data::new();
    let v = edges(4);
    for version in &v {
        release(&data.payloads(), version);
    }
    let dir = data.payloads();
    let mut sync_calls = 0usize;
    let mut saw_hidden_before_delete = false;
    let report = prune_directory_with(
        &dir,
        KEEP_RELEASES,
        &Protected::default(),
        &mut PruneOps {
            dir_uid: nix::unistd::geteuid().as_raw(),
            entry_uid: nix::unistd::geteuid().as_raw(),
            sync: &mut |path| {
                sync_calls += 1;
                if sync_calls == 1 {
                    // On the first flush (between rename and delete), v[0] must already
                    // be hidden under `.pruning-<uuid>` and not yet deleted.
                    assert!(!path.join(&v[0]).exists());
                    saw_hidden_before_delete = names(path)
                        .iter()
                        .any(|name| name.starts_with(PRUNING_PREFIX));
                }
                sync_dir(path)
            },
        },
    );
    assert_eq!(report.removed, vec![v[0].clone()]);
    assert!(saw_hidden_before_delete);
    assert!(sync_calls >= 2);
}

/// When flushing the releases directory fails after rename, deletion is skipped so a
/// power loss cannot leave a half-deleted directory under the old version name (P3-6).
#[test]
fn failed_folder_flush_skips_deletion_and_keeps_hidden_folder() {
    let data = Data::new();
    let v = edges(4);
    for version in &v {
        release(&data.payloads(), version);
    }
    let uid = nix::unistd::geteuid().as_raw();
    let report = prune_directory_with(
        &data.payloads(),
        KEEP_RELEASES,
        &Protected::default(),
        &mut PruneOps {
            dir_uid: uid,
            entry_uid: uid,
            sync: &mut |_| Err(std::io::Error::other("simulated flush failure")),
        },
    );
    assert_eq!(report.removed, Vec::<String>::new());
    assert_eq!(report.failed, vec![v[0].clone()]);
    let hidden: Vec<_> = names(&data.payloads())
        .into_iter()
        .filter(|name| name.starts_with(PRUNING_PREFIX))
        .collect();
    assert_eq!(hidden.len(), 1);
    assert!(
        data.payloads()
            .join(&hidden[0])
            .join("infraternal")
            .exists()
    );
}

/// After a commit keeps the previous release folder, the owner's manual roll back still
/// works and points the boot pointer at it.
#[test]
fn manual_roll_back_works_over_a_retained_previous_folder() {
    let data = Data::new();
    let v = edges(4);
    for version in &v {
        release(&data.installed(), version);
    }
    private(
        &data.installed().join(&v[2]).join("infraternal"),
        b"old image",
    );
    mkdir(&data.updates().join("previous"));
    private(
        &data.updates().join("previous").join("infraternal"),
        b"old image",
    );
    private(&data.updates().join("previous").join(DATABASE), b"sqlite");
    from_record(&data, &v[2]);
    let pending = trial(&data, &v[2], &v[3]);
    commit(&data.0, &pending).unwrap();
    let _ = prune_server_locked(&data.0, &v[3], Some(&v[2])).unwrap();
    let undo = begin_manual_rollback(&data.0, "infraternal", &v[3], &"bb".repeat(32), |_, _| {
        Ok(())
    })
    .unwrap();
    assert_eq!(undo.path, PathBuf::from("/opt/i"));
    assert_eq!(
        std::fs::read_link(data.updates().join("current")).unwrap(),
        Path::new("releases").join(&v[2])
    );
    assert_eq!(
        std::fs::read(data.installed().join(&v[2]).join("infraternal")).unwrap(),
        b"old image"
    );
}

/// After an edge server switches to stable, the newest 3 stable releases hold the 3
/// slots and old edge folders are removed instead of holding the slots forever (P3-7).
#[test]
fn channel_switch_to_stable_keeps_newest_three_stable_and_drops_old_edge() {
    let data = Data::new();
    for version in edges(3) {
        release(&data.payloads(), &version);
    }
    for version in ["1.0.0", "1.1.0", "1.2.0", "1.3.0"] {
        release(&data.payloads(), version);
    }
    let _ = prune_server(&data.0, "1.3.0", Some("1.2.0"));
    assert_eq!(
        names(&data.payloads()),
        vec!["1.1.0".to_owned(), "1.2.0".to_owned(), "1.3.0".to_owned()]
    );
}

/// Immediately after a channel switch from edge to stable, the old-channel undo target
/// stays protected while other old-channel folders are removed (P3-7).
#[test]
fn channel_switch_keeps_protected_other_channel_undo_target() {
    let data = Data::new();
    let edge = edges(3);
    for version in &edge {
        release(&data.payloads(), version);
    }
    release(&data.payloads(), "1.3.0");
    from_record(&data, &edge[2]);
    let _ = prune_server(&data.0, "1.3.0", Some(&edge[2]));
    assert_eq!(
        names(&data.payloads()),
        vec!["1.3.0".to_owned(), edge[2].clone()]
    );
}

/// Time `commit` (the step that holds terminal admission) with real 100 MiB folders:
/// the usual case (one old folder to remove) and production's first run (27).
#[test]
#[ignore = "manual measurement; run with --release -- --ignored --nocapture"]
fn measure_commit_with_and_without_old_releases() {
    use std::io::Write;
    let chunk = vec![0x5Au8; 1 << 20];
    for (label, old) in [("none", 0usize), ("steady", 1), ("first_run", 27)] {
        let mut samples = Vec::new();
        for _ in 0..5 {
            let data = Data::new();
            let v: Vec<String> = edges(30);
            let total = 3 + old;
            let used = &v[..total];
            for version in used {
                release(&data.payloads(), version);
                let mut file =
                    std::fs::File::create(data.payloads().join(version).join("payload")).unwrap();
                for _ in 0..100 {
                    file.write_all(&chunk).unwrap();
                }
            }
            assert!(
                std::process::Command::new("sync")
                    .status()
                    .unwrap()
                    .success()
            );
            let from = &used[total - 2];
            from_record(&data, from);
            let pending = trial(&data, from, &used[total - 1]);
            let started = std::time::Instant::now();
            commit(&data.0, &pending).unwrap();
            samples.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        samples.sort_by(f64::total_cmp);
        println!(
            "COMMIT_BENCH case={label} removed={old} runs=5 min_ms={:.1} median_ms={:.1} max_ms={:.1}",
            samples[0], samples[2], samples[4]
        );
    }
}
