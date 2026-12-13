//! Retention of downloaded release folders on a server (#580; D251, D295, D414).
//!
//! A server downloads signed releases into two places under its data folder:
//! - `<data>/updates/releases/<version>/` — installed server images and web builds
//!   managed by [`crate::apply`].
//! - `<data>/releases/<version>/` — cached add-host payloads populated by the server's
//!   release payload resolver.
//!
//! Without retention, both folders grow on every update. Under D414, this module keeps
//! the newest [`KEEP_RELEASES`] valid release folders (by version order on the running
//! channel) in each directory, plus any release that is currently protected:
//! - the running release,
//! - the staged release (if any),
//! - the release recorded in `previous/from.json` for a D295 undo, and
//! - the switch source (`trial.from_version`) when different from `previous/from.json`.
//!
//! Keeping protected releases may leave more than [`KEEP_RELEASES`] folders on disk when
//! a protected release is older than the newest three or belongs to a prior channel.
//!
//! **Crash safety (P7).** Each removed release is checked for ownership, renamed to a
//! hidden `.pruning-<uuid>` folder in the same directory, the parent directory is
//! flushed, and only then is the hidden folder deleted. If the flush fails, deletion is
//! skipped. A crash between rename and delete never leaves a half-deleted release under
//! a valid version name; the next pruning pass sweeps leftover `.pruning-<uuid>` folders.
//!
//! **Non-blocking and non-fatal.** After a warm switch commits and opens terminal
//! admission, retention runs in its own blocking task under the updates lock
//! ([`prune_server_locked`]). It also runs after `server update adopt` and before
//! staging fails for lack of disk space. Any rename or delete error is logged and
//! recorded in [`PruneReport::failed`] so it is retried next time, and never fails the
//! update.
use crate::{
    apply::sync_dir,
    update::{private_directory_owned_by, staged_version as disk_staged_version, status_of},
};
use std::{
    cmp::Ordering,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// Number of newest release folders kept in each releases directory on a server (#580, D414).
pub const KEEP_RELEASES: usize = 3;

/// Hidden prefix used when moving a release aside before deleting it.
///
/// The leading dot hides the folder from normal listings, and the prefix fails
/// [`infraternal_plugin_api::release_version::channel`] so no release reader treats an
/// interrupted deletion as a valid release.
pub(crate) const PRUNING_PREFIX: &str = ".pruning-";

/// Release versions that retention must never delete, even if keeping them leaves more
/// than [`KEEP_RELEASES`] folders on disk (#580).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Protected {
    /// The release version currently running on this server.
    pub running: Option<String>,
    /// The release version currently staged for a future switch, if any.
    pub staged: Option<String>,
    /// The release version recorded in `previous/from.json` that a D295 undo would restore.
    pub undo: Option<String>,
    /// The switch source version passed from a committed trial (`trial.from_version`),
    /// protected alongside `undo` even if `previous/from.json` disagrees (#580, P3-3).
    pub switch_source: Option<String>,
}

impl Protected {
    /// Whether `version` is protected as the running, staged, undo or switch-source release.
    #[must_use]
    pub fn contains(&self, version: &str) -> bool {
        self.running.as_deref() == Some(version)
            || self.staged.as_deref() == Some(version)
            || self.undo.as_deref() == Some(version)
            || self.switch_source.as_deref() == Some(version)
    }
}

/// Summary of one retention pass over a releases directory, for logging and tests (#580).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    /// Valid release versions kept (newest [`KEEP_RELEASES`] plus any [`Protected`] ones),
    /// ordered newest first.
    pub kept: Vec<String>,
    /// Older release versions removed in this pass.
    pub removed: Vec<String>,
    /// Leftover hidden `.pruning-<uuid>` folders from an earlier interrupted pass that
    /// were deleted.
    pub swept: usize,
    /// Names of entries whose rename or deletion failed; logged and retried next time.
    pub failed: Vec<String>,
}

/// Order two valid release versions, older before newer (#580).
///
/// Edge stamps (`edge-YYYYMMDDTHHMMSSZ`) are fixed-width UTC timestamps and order as
/// text. Stable versions (`major.minor.patch`) order numerically by each component
/// without allocating or overflowing. If a directory holds both channels (after a
/// channel switch), edge releases sort after stable releases so the order is total and
/// transitive.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let a_edge = a.starts_with("edge-");
    let b_edge = b.starts_with("edge-");
    match (a_edge, b_edge) {
        (true, true) => a.cmp(b),
        (false, false) => {
            /// Compare one decimal component numerically without overflowing integers.
            fn numeric_part(part: &str) -> (usize, &str) {
                let digits = part.trim_start_matches('0');
                (digits.len(), digits)
            }
            a.split('.')
                .map(numeric_part)
                .cmp(b.split('.').map(numeric_part))
        }
        (false, true) => Ordering::Less,
        (true, false) => Ordering::Greater,
    }
}

/// Prune `releases_dir` to keep the newest `keep` valid release versions plus any
/// versions in `protected`, sweeping leftover `.pruning-<uuid>` folders first (#580).
///
/// Non-release entries are left untouched. Errors are logged and recorded in
/// [`PruneReport::failed`] so a removal failure never fails an update.
pub fn prune_directory(releases_dir: &Path, keep: usize, protected: &Protected) -> PruneReport {
    let uid = nix::unistd::geteuid().as_raw();
    prune_directory_with(
        releases_dir,
        keep,
        protected,
        &mut PruneOps {
            dir_uid: uid,
            entry_uid: uid,
            sync: &mut sync_dir,
        },
    )
}

/// Internal filesystem seams for deterministic owner-check and flush tests without root.
struct PruneOps<'a> {
    /// Expected owner UID of `releases_dir` itself.
    dir_uid: u32,
    /// Expected owner UID of each entry deleted inside `releases_dir`.
    entry_uid: u32,
    /// Directory flush function called between rename and delete.
    sync: &'a mut dyn FnMut(&Path) -> std::io::Result<()>,
}

/// Core implementation of [`prune_directory`], parameterized by [`PruneOps`] for testing.
fn prune_directory_with(
    releases_dir: &Path,
    keep: usize,
    protected: &Protected,
    ops: &mut PruneOps<'_>,
) -> PruneReport {
    let mut report = PruneReport::default();
    match verify_private_dir(releases_dir, ops.dir_uid) {
        DirCheck::Missing => return report,
        DirCheck::Unsafe(reason) => {
            tracing::warn!(
                directory = %releases_dir.display(),
                reason,
                "release_retention_directory_skipped"
            );
            report.failed.push(
                releases_dir
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .unwrap_or("releases")
                    .to_owned(),
            );
            return report;
        }
        DirCheck::Ok => {}
    }

    let entries = match std::fs::read_dir(releases_dir) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                directory = %releases_dir.display(),
                %error,
                "release_retention_read_dir_failed"
            );
            report.failed.push(
                releases_dir
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .unwrap_or("releases")
                    .to_owned(),
            );
            return report;
        }
    };

    let mut leftovers: Vec<(String, PathBuf)> = Vec::new();
    let mut releases: Vec<(String, PathBuf)> = Vec::new();
    let mut stray_releases: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if is_pruning_name(name) {
            leftovers.push((name.to_owned(), entry.path()));
        } else if infraternal_plugin_api::release_version::channel(name).is_some() {
            let path = entry.path();
            if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
                releases.push((name.to_owned(), path));
            } else {
                // Plain files or symlinks with a release name are not downloaded
                // releases and must never consume one of the `keep` slots (P3-4).
                stray_releases.push((name.to_owned(), path));
            }
        }
    }

    // Sweep hidden `.pruning-<uuid>` folders left by an earlier crash or failed delete.
    for (name, path) in leftovers {
        match delete_owned_entry(&path, ops.entry_uid) {
            Ok(()) => report.swept += 1,
            Err(error) => {
                tracing::warn!(
                    directory = %releases_dir.display(),
                    entry = name,
                    %error,
                    "release_retention_sweep_failed"
                );
                report.failed.push(name);
            }
        }
    }

    // Order valid release folders newest first. When a running release version is known,
    // only releases on the running channel take the `keep` newest slots so old folders
    // from another channel never hold all 3 places after a channel switch (P3-7);
    // other-channel releases stay only while protected (for example as a D295 undo target).
    let active_channel = protected
        .running
        .as_deref()
        .and_then(infraternal_plugin_api::release_version::channel);
    releases.sort_by(|(a, _), (b, _)| compare_versions(b, a));
    let mut to_remove: Vec<(String, PathBuf)> = Vec::new();
    let mut channel_kept = 0usize;
    for (version, path) in releases {
        let on_active_channel = active_channel.is_none_or(|ch| {
            infraternal_plugin_api::release_version::channel(&version) == Some(ch)
        });
        if on_active_channel && channel_kept < keep {
            channel_kept += 1;
            report.kept.push(version);
        } else if protected.contains(&version) {
            report.kept.push(version);
        } else {
            to_remove.push((version, path));
        }
    }
    for (version, path) in stray_releases {
        if !protected.contains(&version) {
            to_remove.push((version, path));
        }
    }

    // Remove each older release atomically: check ownership first, then rename to a
    // hidden name in the same directory, flush the directory entry, and delete it.
    for (version, path) in to_remove {
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.uid() != ops.entry_uid => {
                tracing::warn!(
                    directory = %releases_dir.display(),
                    version,
                    "release_retention_foreign_owner_skipped"
                );
                report.failed.push(version);
                continue;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                tracing::warn!(
                    directory = %releases_dir.display(),
                    version,
                    %error,
                    "release_retention_stat_failed"
                );
                report.failed.push(version);
                continue;
            }
        }
        let hidden = releases_dir.join(format!(
            "{PRUNING_PREFIX}{}",
            uuid::Uuid::new_v4().hyphenated()
        ));
        match std::fs::rename(&path, &hidden) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                tracing::warn!(
                    directory = %releases_dir.display(),
                    version,
                    %error,
                    "release_retention_rename_failed"
                );
                report.failed.push(version);
                continue;
            }
        }
        // Flush the directory before unlinking files inside the hidden folder so a power
        // loss never exposes a half-deleted directory under a valid release name. If the
        // flush fails, skip deletion and let the next pass sweep the hidden folder (P3-6).
        if let Err(error) = (ops.sync)(releases_dir) {
            tracing::warn!(
                directory = %releases_dir.display(),
                version,
                %error,
                "release_retention_sync_failed"
            );
            report.failed.push(version);
            continue;
        }
        match delete_owned_entry(&hidden, ops.entry_uid) {
            Ok(()) => report.removed.push(version),
            Err(error) => {
                tracing::warn!(
                    directory = %releases_dir.display(),
                    version,
                    hidden = %hidden.display(),
                    %error,
                    "release_retention_delete_failed"
                );
                report.failed.push(version);
            }
        }
    }

    if report.swept > 0 || !report.removed.is_empty() {
        let _ = (ops.sync)(releases_dir);
        tracing::info!(
            directory = %releases_dir.display(),
            kept = report.kept.len(),
            removed = report.removed.len(),
            swept = report.swept,
            failed = report.failed.len(),
            "release_retention_pruned"
        );
    } else if !report.failed.is_empty() {
        tracing::warn!(
            directory = %releases_dir.display(),
            failed = report.failed.len(),
            "release_retention_failed"
        );
    }
    report
}

/// Prune both `<data>/updates/releases/` and `<data>/releases/` while acquiring the
/// exclusive `updates/` folder lock first (#580, D414).
///
/// Call this from a detached blocking task after the trial has committed and opened
/// terminal admission so slow deletions never delay an update. Returns `None` if the
/// `updates/` lock cannot be opened (logged and retried next time).
#[must_use]
pub fn prune_server_locked(
    data: &Path,
    running: &str,
    undo_hint: Option<&str>,
) -> Option<(PruneReport, PruneReport)> {
    let updates = data.join("updates");
    let _lock = match crate::update::Locked::open(&updates) {
        Ok(lock) => lock,
        Err(reason) => {
            tracing::warn!(
                directory = %updates.display(),
                reason,
                "release_retention_lock_failed"
            );
            return None;
        }
    };
    Some(prune_server(data, running, undo_hint))
}

/// Prune both `<data>/updates/releases/` and `<data>/releases/` after a committed switch,
/// protecting `running`, the staged release (if any) and the D295 undo target (#580).
///
/// Takes no lock on `updates/` so [`crate::apply::commit`] can call it while already
/// holding the updates folder lock. Returns `(updates_report, payloads_report)`. Never
/// fails the update: removal errors are logged and retried on the next committed switch.
#[must_use]
pub fn prune_server(
    data: &Path,
    running: &str,
    undo_hint: Option<&str>,
) -> (PruneReport, PruneReport) {
    let updates = data.join("updates");
    let state = status_of(&updates, running);
    let undo = crate::apply::read_from_version(&updates);
    let switch_source = undo_hint
        .filter(|version| infraternal_plugin_api::release_version::channel(version).is_some())
        .map(str::to_owned);
    let staged = staged_version(&updates, &state);
    let protected = Protected {
        running: Some(running.to_owned()),
        staged,
        undo,
        switch_source,
    };
    let updates_report = prune_directory(&updates.join("releases"), KEEP_RELEASES, &protected);
    let payloads_report = prune_directory(&data.join("releases"), KEEP_RELEASES, &protected);
    (updates_report, payloads_report)
}

/// Read the currently staged release version via [`crate::update::staged_version`],
/// falling back to `state.staged` when valid (D16).
fn staged_version(updates: &Path, state: &crate::update::UpdateState) -> Option<String> {
    if let Some(version) = disk_staged_version(updates) {
        return Some(version);
    }
    state
        .staged
        .as_deref()
        .filter(|version| infraternal_plugin_api::release_version::channel(version).is_some())
        .map(str::to_owned)
}

/// Whether `name` is one of our `.pruning-<uuid>` hidden folders.
fn is_pruning_name(name: &str) -> bool {
    name.strip_prefix(PRUNING_PREFIX).is_some_and(|id| {
        uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
    })
}

/// Result of checking that a releases directory is safe to read from and prune.
///
/// [`verify_root_release_dir`] returns it for the root release folder; the server's own
/// pruning uses the private check behind [`prune_directory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirCheck {
    /// The directory does not exist yet (nothing to prune).
    Missing,
    /// The path is a symlink, not a directory, owned by another user, or more open than the
    /// check allows; the text says which rule failed.
    Unsafe(&'static str),
    /// The directory is safe to prune.
    Ok,
}

/// The owner every root release folder must have: root (D436, #892).
///
/// Pass this to [`verify_root_release_dir`] in real use; tests pass their own uid so the
/// rule can be checked without root.
pub const ROOT_RELEASE_OWNER: u32 = 0;

/// Whether `metadata` is a real folder (never a link) owned by `expected_uid` that neither
/// its group nor anyone else can write (`mode & 0o022 == 0`).
///
/// This is the rule for the root release folder `/var/lib/infraternal/releases` and its
/// release folders (D436, #892; plan r3 F12). They are 0755 on purpose so the
/// unprivileged server and app file server accounts can read them, so unlike the
/// server's private check (owner only, `mode & 0o077 == 0`) read and search bits for
/// others are allowed; only write bits for others are refused.
#[must_use]
pub fn root_release_directory_owned_by(metadata: &std::fs::Metadata, expected_uid: u32) -> bool {
    metadata.is_dir() && metadata.uid() == expected_uid && metadata.mode() & 0o022 == 0
}

/// Check without following symlinks that `path` is a root release folder: a real folder
/// owned by `expected_uid` (always [`ROOT_RELEASE_OWNER`] outside tests) and not group or
/// world writable, see [`root_release_directory_owned_by`].
///
/// The root release helper (D436) calls this before it prunes or reads
/// `/var/lib/infraternal/releases`. A folder that fails it may have been planted or
/// loosened by someone other than root, so the caller must leave it alone. The server's
/// own pruning of `<data>/releases` and `<data>/updates/releases` keeps its private
/// check and does not use this.
#[must_use]
pub fn verify_root_release_dir(path: &Path, expected_uid: u32) -> DirCheck {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return DirCheck::Missing,
        Err(_) => return DirCheck::Unsafe("could not stat releases directory"),
    };
    if !root_release_directory_owned_by(&metadata, expected_uid) {
        return DirCheck::Unsafe(
            "releases directory is not a root-owned directory closed to writes by others",
        );
    }
    DirCheck::Ok
}

/// Check without following symlinks that `path` is a private (0700) directory owned by
/// `expected_uid`, reusing [`crate::update::private_directory_owned_by`] (D16).
fn verify_private_dir(path: &Path, expected_uid: u32) -> DirCheck {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return DirCheck::Missing,
        Err(_) => return DirCheck::Unsafe("could not stat releases directory"),
    };
    if !private_directory_owned_by(&metadata, expected_uid) {
        return DirCheck::Unsafe(
            "releases directory is not a private directory owned by the server user",
        );
    }
    DirCheck::Ok
}

/// Delete a hidden `.pruning-<uuid>` entry without following symlinks, refusing entries
/// not owned by `expected_uid`.
fn delete_owned_entry(path: &Path, expected_uid: u32) -> std::io::Result<()> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.uid() != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "entry is not owned by the server user",
        ));
    }
    if metadata.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Unit tests for server release retention (#580).
#[cfg(test)]
#[path = "retention_tests.rs"]
mod tests;

/// Break-it review tests for server release retention (J1523; #580, D414).
#[cfg(test)]
#[path = "retention_review_tests.rs"]
mod review_tests;
