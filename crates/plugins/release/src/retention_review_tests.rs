//! Break-it review tests for server release retention (J1523; #580, D414, D295).
#![expect(
    clippy::unwrap_used,
    reason = "unit tests panic on unexpected fixture errors"
)]
use super::*;
use crate::apply::{FROM, PENDING, Pending, Phase, commit};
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
        sessions: Vec::new(),
    };
    private(
        &data.updates().join(PENDING),
        &serde_json::to_vec(&pending).unwrap(),
    );
    pending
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
