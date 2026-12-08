//! Switching to a staged release and undoing a failed one (#211 S4; D251, D295, D217).
//!
//! S3 ([`crate::update`]) keeps one verified release staged. This module holds the
//! file side of applying it. The server ties it to its quiet window, its health
//! check and the warm handoff:
//!
//! 1. **Install.** [`install`] turns a [`Confirmed`] stage into `releases/<version>/`
//!    by renaming the folder, so the open image the verifier hashed stays the same
//!    inode (J734 P3-b). The folder lock stays held until the process execs.
//! 2. **Keep the previous release.** [`Switch::save_previous`] copies the running image
//!    into `previous/`, and the server writes its D295 database copy beside it
//!    (`VACUUM INTO` [`Switch::database_copy`]).
//! 3. **Mark the switch.** [`Switch::begin`] writes `pending.json` in phase
//!    [`Phase::Switching`] just before the warm exec. It names both releases by the
//!    SHA-256 of their images, so a process can tell at startup which side it is.
//! 4. **Startup.** Every server start calls [`resume`] before it opens the database:
//!    - The new release (B) moves the phase to [`Phase::Trial`] and runs its health
//!      check. Then it calls [`commit`] or [`begin_rollback`].
//!    - The previous release (A), when it finds that B ran (phase `trial` or
//!      `rollback`), puts the database copy back before anything opens it. It records
//!      the update as undone and pauses B.
//!
//! **The boot pointer.** `current` is a symlink to `releases/<version>`. It changes
//! only in [`commit`], after the health check passed, so a crash or kill of B during
//! its trial starts A again (D295: "the previous version stays the one that starts on
//! any restart until the new one passes its health check"). A service that should
//! follow updates across cold starts runs `updates/current/<image>` (S6 points the
//! production unit there).
//!
//! **One live server.** Every switch, forward or back, is a same-PID exec, so two
//! server processes never run at once. The mesh identity is never lost: it lives in
//! `<data>/mesh/` (#489), and the switch mirrors it to the legacy runtime path for a
//! previous build, which an undo requires before it starts.
//!
//! Layout inside `<data>/updates/` (all of it root-only, under the S3 folder lock):
//!
//! ```text
//! current -> releases/<v>     the release that starts (after its health check)
//! releases/<v>/               VERSION, SHA256SUMS, SHA256SUMS.csig and the image (0700),
//!                             plus web/, the release's unpacked web build (#211 S6)
//! previous/                   the image that ran before the last switch, its web/
//!                             (hard links), and database.sqlite, its D295 database copy
//! pending.json                the switch in flight (see [`Pending`])
//! ```
use crate::update::{
    APPLIED, Applied, Confirmed, Locked, NOT_APPLIED, UNDONE, now, open_private, status_of,
};
use infraternal_plugin_api::authority::RestartAudit;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// The record of the release that ran before the last switch, inside `previous/`: its
/// version and executable path. [`Switch::begin`] writes it, so a manual roll back
/// knows what `previous/` holds long after the marker is gone (#211 S5).
pub const FROM: &str = "from.json";
/// Why the owner undid a committed update by hand; the recorded reason of a manual roll back.
pub const MANUAL: &str = "the owner rolled the update back";
/// The marker of a switch in flight, inside `updates/`.
pub const PENDING: &str = "pending.json";
/// Durable intent written before either rollback-copy rename.
const HANDOFF: &str = "previous-handoff.json";
/// This name is outside the update sweep until the new boot pointer is durable.
const HELD_PREVIOUS: &str = "previous-held";

/// The database file every server keeps in its data folder.
pub const DATABASE: &str = "infraternal.sqlite";
/// The largest `pending.json` accepted.
const MAX_PENDING: u64 = 8192;

/// Why B undid itself when its health check failed.
pub const UNHEALTHY: &str = "the new release failed its health check";
/// Why B undid itself when it could not publish the image used for local logins.
pub const LOGIN_IMAGE_FAILED: &str =
    "the new release could not prepare the login image for local shells";
/// Why B undid itself when its health check had not passed after the trial limit
/// (about 2 minutes, D295).
pub const TIMED_OUT: &str = "the new release did not pass its health check in time";
/// Why B undid itself when it could not start serving at all, for example because its
/// database migration failed.
pub const FAILED_TO_START: &str = "the new release could not start serving";
/// Why B undid itself when, by the trial limit, it still did not list every session A
/// recorded that is still alive: it cannot serve the sessions people have open.
pub const SESSIONS_MISSING: &str = "the new release did not list the live sessions";
/// Why A undid B when B stopped during its trial (a crash, a kill or a reboot).
pub const STOPPED_IN_TRIAL: &str = "the new release stopped during its health check";
/// Why A paused B when B's exec failed and A came back without B running.
pub const DID_NOT_START: &str = "the new release could not start";
/// Recorded when the previous release runs again but could not put its database copy
/// back yet: the marker stays, so its next start tries again, and the new release
/// stays paused.
pub const RESTORE_PENDING: &str =
    "the previous release runs again, but its database copy could not be restored yet";
/// Recorded when the previous release served on the new release's database because
/// its copy could not be restored at start: restoring it later would drop everything
/// written since, so the marker is dropped instead (J1085).
pub const NOT_RESTORED: &str =
    "the previous release runs again, but its database copy could not be restored";
/// Why a new release on trial refuses to open the database: it could not record
/// its trial in the marker, so nothing would check it or undo it (J1085).
pub const TRIAL_NOT_RECORDED: &str = "the new release could not record its trial";
/// Why a marker that names neither the running image nor its predecessor was dropped.
pub const INTERRUPTED: &str = "the update was interrupted by a different server binary";

/// Where a switch is (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// A is about to exec B; B has not started yet.
    Switching,
    /// B started and runs its health check.
    Trial,
    /// B passed its health check and is publishing the boot pointer.
    Commit,
    /// B failed and is execing A.
    Rollback,
}

/// One receipt per immutable admission, outside the active switch marker.
const FORWARD_RECEIPT_PREFIX: &str = "forward-audit-";

/// The terminal switch results carried across a restart to the originating audit row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardOutcome {
    /// The new release passed its checks and committed.
    Applied,
    /// The switch left the server on the previous release.
    Undone,
    /// The server could not finish the switch.
    NotApplied,
    /// The running release gave up undoing a failed trial.
    UndoFailed,
    /// The previous release serves without restoring the database copy.
    NotRestored,
}

impl ForwardOutcome {
    /// The stable result recorded by update status and audit.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => APPLIED,
            Self::Undone => UNDONE,
            Self::NotApplied => NOT_APPLIED,
            Self::UndoFailed => UNDO_FAILED,
            Self::NotRestored => NOT_RESTORED,
        }
    }
}

/// The exact audit row, verified target and result of a manual forward switch.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardReceipt {
    /// The pending audit row's identity.
    pub audit: RestartAudit,
    /// The verified release named by the audit row.
    pub version: String,
    /// The on-disk switch result.
    pub outcome: ForwardOutcome,
}

/// The switch in flight, written by A before the exec and updated by B (`pending.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// Where the switch is.
    pub phase: Phase,
    /// A's release version (its compiled version).
    pub from_version: String,
    /// SHA-256 of A's image, as hex. B admits `previous/` only with these bytes.
    pub from_sha256: String,
    /// A's own executable path (argv\[0\]), given back to A when B undoes the switch.
    pub from_path: PathBuf,
    /// B's release version.
    pub to_version: String,
    /// SHA-256 of B's image, as hex.
    pub to_sha256: String,
    /// Whether A had the CA unlocked. B must too, or its health check fails (D217).
    pub ca_warm: bool,
    /// When A began the switch, in Unix seconds.
    pub started: i64,
    /// Why B is being undone, once it is.
    pub reason: Option<String>,
    /// How many times B came back after its undo exec failed (see [`MAX_UNDO_ATTEMPTS`]).
    #[serde(default)]
    pub undo_attempts: u32,
    /// The pending governed write for a manually requested forward switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_audit: Option<RestartAudit>,
    /// The live terminal sessions A served when it began the switch, as simple-form
    /// UUIDs. B's trial passes only once B lists every one of them whose shim is still
    /// alive; sessions that exited meanwhile do not count (owner, 2026-11-21, J1085 F4).
    #[serde(default)]
    pub sessions: Vec<String>,
}

/// How often B retries the warm undo when its exec of A keeps failing. After that B keeps
/// serving and the marker stays in phase `rollback`, so A's next cold start still
/// restores its database copy. B never exits on its own: an exit is a cold start that
/// locks the CA (D168), and its service manager may clear the runtime directory.
pub const MAX_UNDO_ATTEMPTS: u32 = 3;
/// The [`Resume::Finished`] outcome once B gave up undoing itself.
pub const UNDO_FAILED: &str = "undo-failed";

/// A confirmed release installed as `releases/<version>/` and ready to switch to.
///
/// It owns the folder lock and the verified image file until the process execs (both
/// are close-on-exec, so the exec releases them) or the switch is given up with
/// [`Switch::abandon`].
pub struct Switch {
    /// The release version.
    version: String,
    /// The open, verified image, now at [`Switch::path`].
    image: File,
    /// `updates/releases/<version>/<artifact>`.
    path: PathBuf,
    /// The S3 folder lock.
    lock: Locked,
}

/// A private rollback copy, kept apart from the last good backup until the switch.
pub struct PreparedPrevious {
    /// The private folder is removed on drop unless the switch publishes it.
    folder: crate::update::Download,
    /// Digest of the running image kept in the folder.
    pub sha256: String,
}

impl PreparedPrevious {
    /// Where the server can copy the database before publishing the switch.
    #[must_use]
    pub fn database_copy(&self) -> PathBuf {
        self.folder.path.join(DATABASE)
    }
}

/// Install the confirmed release as `releases/<version>/` and keep it locked.
///
/// The staged folder is renamed, never copied, so the open verified image stays the
/// file that runs. A release that carries a web build (`infraternal-web.tar`, verified
/// with the image when the stage was confirmed) gets it unpacked into
/// `releases/<version>/web/`, which the release then serves ([`crate::web`], #211 S6). The image is made executable (0700) so `current/<image>` can be a
/// service's executable after [`commit`]. The installed image is still checked against
/// its signature on a sealed copy before the exec; see the server's switch.
/// # Errors
/// The folder could not be renamed or saved.
pub fn install(confirmed: Confirmed, artifact: &str) -> Result<Switch, &'static str> {
    let saved = "the update could not be installed";
    let (version, image, lock) = confirmed.into_parts();
    let updates = lock.directory().to_owned();
    lock.sweep()?;
    let releases = updates.join("releases");
    private_folder(&releases).map_err(|()| saved)?;
    let target = releases.join(&version);
    remove_entry(&lock, &target)?;
    // The web build is unpacked before the rename, into a folder the sweep removes if
    // this stops halfway, so `releases/<version>/` appears whole or not at all.
    let web = unpack_web(&lock, &updates.join("staged"))?;
    std::fs::rename(updates.join("staged"), &target).map_err(|_| saved)?;
    if let Some(web) = &web {
        std::fs::rename(
            web.path.join(crate::web::FOLDER),
            target.join(crate::web::FOLDER),
        )
        .map_err(|_| saved)?;
    }
    image
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|_| saved)?;
    sync(&releases).map_err(|()| saved)?;
    lock.sync()?;
    Ok(Switch {
        path: target.join(artifact),
        version,
        image,
        lock,
    })
}

/// Unpack the staged web build, when the stage has one, into a fresh `download-*`
/// folder and return it (its `web/` is moved into place by [`install`]).
///
/// The archive was verified with the image by [`crate::update::Updater::confirm_staged`],
/// and the folder lock held since then keeps it unchanged.
fn unpack_web(
    lock: &Locked,
    staged: &Path,
) -> Result<Option<crate::update::Download>, &'static str> {
    let archive = staged.join(crate::web::ARCHIVE);
    if std::fs::symlink_metadata(&archive).is_err() {
        return Ok(None);
    }
    let archive = open_private(&archive)?;
    let folder = lock.download()?;
    crate::web::extract(&archive, &folder.path.join(crate::web::FOLDER))?;
    Ok(Some(folder))
}

impl Switch {
    /// The release version being switched to.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The verified image file. Switch from this file, never by reopening [`Self::path`].
    #[must_use]
    pub fn file(&self) -> &File {
        &self.image
    }

    /// Where the image is installed: the new process's argv\[0\], and the folder whose
    /// signed metadata the switch re-checks.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// SHA-256 of the image to switch to, as hex. Reads the open verified file.
    /// # Errors
    /// The image could not be read.
    pub fn digest(&self) -> Result<String, &'static str> {
        digest(&self.image)
    }

    /// Prepare the running release in a private folder without replacing the last backup.
    /// # Errors
    /// The running image could not be copied into the private folder.
    pub fn prepare_previous(
        &self,
        running: &File,
        artifact: &str,
        web: Option<&Path>,
    ) -> Result<PreparedPrevious, &'static str> {
        let saved = "the previous release could not be kept";
        let folder = self.lock.download()?;
        let mut copy = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(folder.path.join(artifact))
            .map_err(|_| saved)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 1 << 16];
        let mut offset = 0u64;
        loop {
            // Positional reads leave the shared offset of the caller's handle alone.
            let count = std::os::unix::fs::FileExt::read_at(running, &mut buffer, offset)
                .map_err(|_| saved)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            copy.write_all(&buffer[..count]).map_err(|_| saved)?;
            offset += count as u64;
        }
        copy.sync_all().map_err(|_| saved)?;
        if let Some(web) = web {
            let target = folder.path.join(crate::web::FOLDER);
            if let Err(reason) = crate::web::mirror(web, &target) {
                remove_entry(&self.lock, &target)?;
                tracing::warn!(reason, outcome = "previous_web_not_kept", "update_prepare");
            }
        }
        sync(&folder.path).map_err(|()| saved)?;
        Ok(PreparedPrevious {
            folder,
            sha256: hex(&hasher.finalize()),
        })
    }

    /// Publish the trial backup after saving a durable reference to the current
    /// rollback copy. A crash before the boot pointer commits restores that copy.
    /// # Errors
    /// The journal or either backup rename could not be made durable.
    pub fn publish_previous(&self, mut prepared: PreparedPrevious) -> Result<(), &'static str> {
        let saved = "the previous release could not be kept";
        let updates = self.lock.directory();
        let previous = updates.join("previous");
        let held = updates.join(HELD_PREVIOUS);
        recover_previous(&self.lock, None)?;
        if std::fs::symlink_metadata(&held).is_ok() {
            return Err(saved);
        }
        let had_previous = match std::fs::symlink_metadata(&previous) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(saved),
        };
        write_private_marker(
            &self.lock,
            HANDOFF,
            &PreviousHandoff {
                to_version: self.version.clone(),
                had_previous,
            },
            saved,
        )?;
        if had_previous {
            std::fs::rename(&previous, &held).map_err(|_| saved)?;
            self.lock.sync()?;
        }
        std::fs::rename(&prepared.folder.path, &previous).map_err(|_| saved)?;
        prepared.folder.published = true;
        self.lock.sync()
    }

    /// Return an unauthorized update to staging without changing the boot pointer or backup.
    /// # Errors
    /// The verified release could not be moved back to staging.
    pub fn restore_stage(self, reason: &'static str, current: &str) -> Result<(), &'static str> {
        let release = self
            .path
            .parent()
            .ok_or("the staged release has no folder")?;
        remove_entry(&self.lock, &release.join(crate::web::FOLDER))?;
        let updates = self.lock.directory();
        std::fs::rename(release, updates.join("staged"))
            .map_err(|_| "the release could not be returned to staging")?;
        let mut state = status_of(updates, current);
        state.applied = Some(record(&self.version, NOT_APPLIED, Some(reason)));
        self.lock.write_state(&state)
    }

    /// Write `pending.json` (phase [`Phase::Switching`]): the last step before the exec.
    /// # Errors
    /// The marker could not be saved.
    pub fn begin(&self, pending: &Pending) -> Result<(), &'static str> {
        // The record of what `previous/` holds goes first, so a marker always has it.
        write_from(&self.lock, &pending.from_version, &pending.from_path)?;
        write_pending(&self.lock, pending)
    }

    /// Give the switch up before the exec: remove the marker and the installed release,
    /// and record `reason`. Nothing that ran is changed.
    /// # Errors
    /// The update folder could not be cleaned up.
    pub fn abandon(self, current: &str, reason: &'static str) -> Result<(), &'static str> {
        let updates = self.lock.directory().to_owned();
        remove_pending(&self.lock)?;
        recover_previous(&self.lock, None)?;
        remove_entry(&self.lock, &updates.join("releases").join(&self.version))?;
        let mut state = status_of(&updates, current);
        state.applied = Some(record(&self.version, NOT_APPLIED, Some(reason)));
        self.lock.write_state(&state)
    }
}

/// Recover a prepared replacement of the rollback copy without guessing which rename ran.
#[derive(Serialize, Deserialize)]
struct PreviousHandoff {
    /// Only a durable boot pointer to this version releases the previous rollback copy.
    to_version: String,
    /// Distinguish no original copy from a crash before moving the original copy aside.
    had_previous: bool,
}

/// Resolve a backup handoff after a refused switch, interrupted process or healthy commit.
/// The update lock keeps both the candidate and the held copy out of competing writers.
fn recover_previous(lock: &Locked, committed: Option<&str>) -> Result<(), &'static str> {
    let updates = lock.directory();
    let marker = updates.join(HANDOFF);
    if !marker
        .try_exists()
        .map_err(|_| "the backup journal could not be read")?
    {
        return Ok(());
    }
    let mut bytes = Vec::new();
    open_private(&marker)?
        .take(MAX_PENDING + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "the backup journal could not be read")?;
    let handoff: PreviousHandoff =
        serde_json::from_slice(&bytes).map_err(|_| "the backup journal could not be read")?;
    let previous = updates.join("previous");
    let held = updates.join(HELD_PREVIOUS);
    if let Some(version) = committed {
        if version != handoff.to_version {
            return Err("the backup journal names a different release");
        }
        remove_entry(lock, &held)?;
    } else if held
        .try_exists()
        .map_err(|_| "the held backup could not be read")?
    {
        remove_entry(lock, &previous)?;
        std::fs::rename(&held, &previous).map_err(|_| "the held backup could not be restored")?;
        lock.sync()?;
    } else if !handoff.had_previous {
        remove_entry(lock, &previous)?;
    }
    std::fs::remove_file(marker).map_err(|_| "the backup journal could not be removed")?;
    lock.sync()
}

/// What a starting server must do about a switch in flight; see [`resume`].
#[derive(Debug, PartialEq, Eq)]
pub enum Resume {
    /// Nothing is in flight.
    Idle,
    /// This process is the new release on trial: run the health check, then [`commit`]
    /// or [`begin_rollback`]. A marker that already carries a `reason` means B started
    /// again mid-trial, or came back after its undo exec failed: the trial has failed
    /// and B undoes itself again.
    Trial(Pending),
    /// The switch was finished at this start (as the previous release), or B gave up
    /// undoing itself ([`UNDO_FAILED`]); the outcome is recorded.
    Finished(&'static str),
    /// A forward marker settled after restart. The server can finish its original audit row.
    ForwardSettled {
        /// The action identity and exact target carried across exec.
        pending: Pending,
        /// The terminal outcome of the switch.
        outcome: &'static str,
    },
}

/// Decide, before the database opens, what this starting server does about a switch
/// in flight, and do the previous release's part of an undo.
///
/// `data` is the data folder, `current` this process's version, and `own` returns the
/// SHA-256 of this process's image (only called when a marker exists, so a normal
/// start never hashes anything). As the previous release after B ran, this restores
/// `previous/database.sqlite` over the database (removing its WAL and shared-memory
/// files first) before returning, then records the update as undone and pauses B.
/// # Errors
/// The update folder is unsafe, or the marker or database could not be handled. The
/// caller then keeps the marker and starts anyway: a failed undo must never block
/// the server from serving.
pub fn resume(
    data: &Path,
    current: &str,
    own: impl FnOnce() -> Result<String, &'static str>,
) -> Result<Resume, &'static str> {
    resume_with(data, current, own, |_live, _restored| {})
}

/// [`resume`] with a step the caller runs while a database restore is under way.
///
/// `before_swap(live, restored)` runs only when a restore happens, after the copy has
/// been written to the private `restored` file and before it replaces `live`, which
/// still holds the database B wrote. The server uses it to carry the writer-ID floor
/// from `live` into `restored`, so the floor and the restore land in one rename: a
/// crash at any point leaves either the untouched database or the finished one with
/// its floor, never a restored database that lost it (J1180 F5). Every other path
/// (a trial that starts, an exec that failed before B ran, a foreign marker) never
/// calls it, so it never touches the database (J1085).
/// # Errors
/// As [`resume`].
pub fn resume_with(
    data: &Path,
    current: &str,
    own: impl FnOnce() -> Result<String, &'static str>,
    before_swap: impl FnOnce(&Path, &Path),
) -> Result<Resume, &'static str> {
    let updates = data.join("updates");
    if std::fs::symlink_metadata(updates.join(PENDING)).is_err()
        && std::fs::symlink_metadata(updates.join(HANDOFF)).is_err()
    {
        return Ok(Resume::Idle);
    }
    let lock = Locked::open(&updates)?;
    let Some(mut pending) = read_pending(&updates) else {
        remove_pending(&lock)?;
        recover_previous(&lock, None)?;
        return Ok(Resume::Idle);
    };
    if let Some(receipt) = recorded_forward(&lock, &pending) {
        finish_recorded(&lock, &pending, receipt.outcome)?;
        return Ok(finished_resume(pending, receipt.outcome));
    }
    let own = own()?;
    if own == pending.to_sha256 {
        // A trial that cannot be recorded must not run at all: the caller then stays
        // off the database and stops, so the previous release starts instead (J1085).
        let record =
            |pending: &Pending| write_pending(&lock, pending).map_err(|_| TRIAL_NOT_RECORDED);
        return match pending.phase {
            Phase::Switching => {
                pending.phase = Phase::Trial;
                record(&pending)?;
                Ok(Resume::Trial(pending))
            }
            Phase::Commit => {
                commit_locked(&lock, &pending)?;
                Ok(Resume::ForwardSettled {
                    pending,
                    outcome: APPLIED,
                })
            }
            // B started again mid-trial (a reload or a restart into B): it is not
            // healthy as far as anyone can tell, so its trial fails.
            Phase::Trial => {
                pending.reason = Some(STOPPED_IN_TRIAL.to_owned());
                Ok(Resume::Trial(pending))
            }
            // The exec of A failed and the late-exec recovery brought B back.
            Phase::Rollback if pending.undo_attempts < MAX_UNDO_ATTEMPTS => {
                pending.undo_attempts += 1;
                record(&pending)?;
                Ok(Resume::Trial(pending))
            }
            Phase::Rollback => Ok(Resume::Finished(UNDO_FAILED)),
        };
    }
    let mut state = status_of(&updates, current);
    let outcome = if own == pending.from_sha256 {
        let reason = match pending.phase {
            Phase::Switching => DID_NOT_START,
            Phase::Trial | Phase::Commit => STOPPED_IN_TRIAL,
            Phase::Rollback => undo_reason(pending.reason.as_deref()),
        };
        // B never ran after a failed exec, so the database is still A's own.
        if pending.phase != Phase::Switching
            && let Err(failed) =
                restore_database(data, &updates.join("previous").join(DATABASE), before_swap)
        {
            // Never leave B eligible: without the pause the timer would stage and apply
            // it again at once. The marker stays, so the next start retries the restore.
            state.applied = Some(record(&pending.to_version, UNDONE, Some(RESTORE_PENDING)));
            state.paused = Some(pending.to_version.clone());
            lock.write_state(&state)?;
            return Err(failed);
        }
        remove_entry(&lock, &updates.join("releases").join(&pending.to_version))?;
        state.applied = Some(record(&pending.to_version, UNDONE, Some(reason)));
        state.paused = Some(pending.to_version.clone());
        ForwardOutcome::Undone
    } else {
        state.applied = Some(record(&pending.to_version, NOT_APPLIED, Some(INTERRUPTED)));
        ForwardOutcome::NotApplied
    };
    lock.write_state(&state)?;
    finish_pending(&lock, &pending, outcome)?;
    Ok(finished_resume(pending, outcome))
}

/// Preserve the action identity as a startup hint while its receipt stays on disk.
fn finished_resume(pending: Pending, outcome: ForwardOutcome) -> Resume {
    if pending.forward_audit.is_some() {
        Resume::ForwardSettled {
            pending,
            outcome: outcome.as_str(),
        }
    } else {
        Resume::Finished(outcome.as_str())
    }
}

/// The recorded reason for an undo B began with `reason`: one of the reasons B gives
/// itself ([`UNHEALTHY`], [`TIMED_OUT`], [`FAILED_TO_START`]), or [`STOPPED_IN_TRIAL`]
/// for anything else (B stopped before it could say why). The marker is a file, so
/// only these known texts are ever copied into the update state.
#[must_use]
pub fn undo_reason(reason: Option<&str>) -> &'static str {
    [
        UNHEALTHY,
        LOGIN_IMAGE_FAILED,
        TIMED_OUT,
        FAILED_TO_START,
        SESSIONS_MISSING,
        MANUAL,
    ]
    .into_iter()
    .find(|known| Some(*known) == reason)
    .unwrap_or(STOPPED_IN_TRIAL)
}

/// Settle a marker that outlived its switch, once this release serves (J1085).
///
/// Call it when the server is serving and is not itself on trial. A marker is still
/// there only if this start could not finish it: the previous release could not
/// restore its database copy, or the new release gave up undoing itself
/// ([`UNDO_FAILED`]). Either way this process now serves on the database as it is.
/// Restoring the copy at some later start would silently drop everything written
/// since, which D295 never accepted, so the marker is removed here and the outcome
/// recorded: [`NOT_RESTORED`] (the new release stays paused) or [`UNDO_FAILED`].
/// `own` returns this process's image digest. Returns the recorded outcome, or `None`
/// when no marker is left.
/// # Errors
/// The update folder is unsafe, or the marker or state could not be saved.
pub fn settle_served(
    data: &Path,
    current: &str,
    own: impl FnOnce() -> Result<String, &'static str>,
) -> Result<Option<&'static str>, &'static str> {
    let updates = data.join("updates");
    if std::fs::symlink_metadata(updates.join(PENDING)).is_err()
        && std::fs::symlink_metadata(updates.join(HANDOFF)).is_err()
    {
        return Ok(None);
    }
    let lock = Locked::open(&updates)?;
    let Some(pending) = read_pending(&updates) else {
        remove_pending(&lock)?;
        recover_previous(&lock, None)?;
        return Ok(None);
    };
    if let Some(receipt) = recorded_forward(&lock, &pending) {
        finish_recorded(&lock, &pending, receipt.outcome)?;
        return Ok(Some(receipt.outcome.as_str()));
    }
    let own = own()?;
    if own == pending.to_sha256 && pending.phase == Phase::Commit {
        commit_locked(&lock, &pending)?;
        return Ok(Some(APPLIED));
    }
    let mut state = status_of(&updates, current);
    let (reason, outcome) = if own == pending.from_sha256 {
        let (reason, outcome) = if pending.phase == Phase::Switching {
            (DID_NOT_START, ForwardOutcome::Undone)
        } else {
            (NOT_RESTORED, ForwardOutcome::NotRestored)
        };
        remove_entry(&lock, &updates.join("releases").join(&pending.to_version))?;
        state.paused = Some(pending.to_version.clone());
        state.applied = Some(record(&pending.to_version, UNDONE, Some(reason)));
        (reason, outcome)
    } else if own == pending.to_sha256 {
        state.applied = Some(record(&pending.to_version, NOT_APPLIED, Some(UNDO_FAILED)));
        (UNDO_FAILED, ForwardOutcome::UndoFailed)
    } else {
        state.applied = Some(record(&pending.to_version, NOT_APPLIED, Some(INTERRUPTED)));
        (INTERRUPTED, ForwardOutcome::NotApplied)
    };
    lock.write_state(&state)?;
    finish_pending(&lock, &pending, outcome)?;
    Ok(Some(reason))
}

/// Read the private receipts for manual switches that still need an audit acknowledgement.
#[must_use]
pub fn forward_receipts(data: &Path) -> Vec<ForwardReceipt> {
    let Ok(entries) = std::fs::read_dir(data.join("updates")) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(FORWARD_RECEIPT_PREFIX) && name.ends_with(".json")
        })
        .filter_map(|entry| read_forward_receipt(&entry.path()))
        .collect()
}

/// Remove the same receipt after SQLite records its outcome or confirms its audit is gone.
/// # Errors
/// The updates folder cannot be locked, the switch still needs its receipt for cleanup,
/// or the receipt cannot be removed.
pub fn acknowledge_forward_receipt(
    data: &Path,
    receipt: &ForwardReceipt,
) -> Result<(), &'static str> {
    if infraternal_plugin_api::release_version::channel(&receipt.version).is_none() {
        return Err("the update audit receipt has an invalid release");
    }
    let lock = Locked::try_open(&data.join("updates"))?;
    let name = forward_receipt_name(&receipt.audit)
        .ok_or("the update audit receipt has an invalid admission")?;
    let path = lock.directory().join(name);
    if read_forward_receipt(&path).as_ref() != Some(receipt) {
        return Ok(());
    }
    if let Some(pending) = read_pending(lock.directory())
        && pending.forward_audit.as_ref() == Some(&receipt.audit)
        && pending.to_version == receipt.version
    {
        return Err("the switch still needs its receipt for recovery");
    }
    std::fs::remove_file(path).map_err(|_| "the update audit receipt could not be removed")?;
    lock.sync()
}

/// Read a terminal receipt if the active switch stopped after saving its outcome.
fn recorded_forward(lock: &Locked, pending: &Pending) -> Option<ForwardReceipt> {
    let audit = pending.forward_audit.as_ref()?;
    let name = forward_receipt_name(audit)?;
    read_forward_receipt(&lock.directory().join(name))
        .filter(|receipt| receipt.audit == *audit && receipt.version == pending.to_version)
}

/// The private filename for a canonical admission ID.
fn forward_receipt_name(audit: &RestartAudit) -> Option<String> {
    let admission = uuid::Uuid::parse_str(&audit.admission).ok()?.simple();
    if admission.to_string() != audit.admission {
        return None;
    }
    Some(format!("{FORWARD_RECEIPT_PREFIX}{admission}.json"))
}

/// Read a bounded regular file whose name and validated contents agree.
fn read_forward_receipt(path: &Path) -> Option<ForwardReceipt> {
    let mut bytes = Vec::new();
    open_private(path)
        .ok()?
        .take(MAX_PENDING + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_PENDING {
        return None;
    }
    let receipt: ForwardReceipt = serde_json::from_slice(&bytes).ok()?;
    infraternal_plugin_api::release_version::channel(&receipt.version)?;
    let name = forward_receipt_name(&receipt.audit)?;
    (path.file_name()?.to_str()? == name).then_some(receipt)
}

/// Keep the terminal result durable before final cleanup can discard the switch details.
fn finish_pending(
    lock: &Locked,
    pending: &Pending,
    outcome: ForwardOutcome,
) -> Result<(), &'static str> {
    if let Some(audit) = &pending.forward_audit {
        let name = forward_receipt_name(audit)
            .ok_or("the update audit receipt has an invalid admission")?;
        let receipt = ForwardReceipt {
            audit: audit.clone(),
            version: pending.to_version.clone(),
            outcome,
        };
        write_private_marker(
            lock,
            &name,
            &receipt,
            "the update audit receipt could not be saved",
        )?;
        finish_recorded(lock, pending, outcome)
    } else if outcome == ForwardOutcome::Applied {
        finish_recorded(lock, pending, outcome)
    } else {
        remove_pending(lock)?;
        recover_previous(lock, None)
    }
}

/// Finish backup cleanup without replaying a database restore or a boot pointer change.
fn finish_recorded(
    lock: &Locked,
    pending: &Pending,
    outcome: ForwardOutcome,
) -> Result<(), &'static str> {
    let committed = (outcome == ForwardOutcome::Applied).then_some(pending.to_version.as_str());
    recover_previous(lock, committed)?;
    remove_pending(lock)
}

/// Whether a switch is in flight here (`pending.json` exists). A server never starts
/// another switch until the last one is committed or undone.
#[must_use]
pub fn in_flight(data: &Path) -> bool {
    std::fs::symlink_metadata(data.join("updates").join(PENDING)).is_ok()
}

/// Make B the release that starts after its health check and record the outcome.
/// Point `current` at `releases/<B>`. For a manual apply, leave a separate
/// receipt until the server acknowledges its durable audit.
///
/// `previous/` (A and the database copy) is kept until the next update (D295), for a
/// manual roll back. Retention of older release folders runs after the trial opens to
/// terminals, in its own blocking task under the updates lock
/// ([`crate::retention::prune_server_locked`], #580, D414), so deleting old releases
/// never delays terminal admission.
/// # Errors
/// The marker no longer describes this trial, or the pointer could not be saved.
pub fn commit(data: &Path, trial: &Pending) -> Result<(), &'static str> {
    let updates = data.join("updates");
    let lock = Locked::open(&updates)?;
    if read_pending(&updates).as_ref() != Some(trial) {
        return Err("the update marker changed during the health check");
    }
    commit_locked(&lock, trial)
}

/// Finish a healthy trial or replay one whose boot pointer was already saved.
fn commit_locked(lock: &Locked, trial: &Pending) -> Result<(), &'static str> {
    if trial.phase != Phase::Commit {
        let mut committed = trial.clone();
        committed.phase = Phase::Commit;
        write_pending(lock, &committed)?;
    }
    point_current(lock, &trial.to_version)?;
    let mut state = status_of(lock.directory(), &trial.to_version);
    state.applied = Some(record(&trial.to_version, APPLIED, None));
    if state.paused.as_deref() == Some(trial.to_version.as_str()) {
        state.paused = None;
    }
    lock.write_state(&state)?;
    finish_pending(lock, trial, ForwardOutcome::Applied)
}

/// What B needs to exec A again: the kept image, its expected SHA-256 and A's argv\[0\].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undo {
    /// `updates/previous/<artifact>`.
    pub image: PathBuf,
    /// The SHA-256 A recorded for its own image; anything else is refused.
    pub sha256: String,
    /// A's executable path, restored as argv\[0\].
    pub path: PathBuf,
}

/// Mark the trial as failed (phase [`Phase::Rollback`], with `reason`) and return what
/// B needs to exec A. A finishes the undo in [`resume`].
/// # Errors
/// The marker no longer describes this trial, or could not be saved.
pub fn begin_rollback(
    data: &Path,
    trial: &Pending,
    artifact: &str,
    reason: &'static str,
) -> Result<Undo, &'static str> {
    let updates = data.join("updates");
    let lock = Locked::open(&updates)?;
    let mut pending = read_pending(&updates)
        .filter(|pending| pending.to_sha256 == trial.to_sha256)
        .ok_or("the update marker changed during the health check")?;
    pending.phase = Phase::Rollback;
    pending.reason = Some(reason.to_owned());
    write_pending(&lock, &pending)?;
    Ok(Undo {
        image: updates.join("previous").join(artifact),
        sha256: pending.from_sha256,
        path: pending.from_path,
    })
}

/// What `previous/` holds, as [`FROM`] records it.
#[derive(Serialize, Deserialize)]
struct Previous {
    /// The version that ran before the last switch.
    version: String,
    /// Its executable path (argv\[0\]).
    path: PathBuf,
}

/// Write `previous/from.json` (private, flushed). `previous/` exists: [`Switch::save_previous`] made it.
fn write_from(lock: &Locked, version: &str, path: &Path) -> Result<(), &'static str> {
    let saved = "the previous release could not be recorded";
    // Without a kept release there is nothing to record (and nothing to roll back to).
    if !lock.directory().join("previous").is_dir() {
        return Ok(());
    }
    let target = lock.directory().join("previous").join(FROM);
    let temporary = target.with_extension("tmp");
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|_| saved)?;
    let bytes = serde_json::to_vec(&Previous {
        version: version.to_owned(),
        path: path.to_owned(),
    })
    .map_err(|_| saved)?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| saved)?;
    std::fs::rename(&temporary, &target).map_err(|_| saved)?;
    lock.sync()
}

/// Read `previous/from.json`; `None` when absent, unsafe or not a release version.
fn read_from(updates: &Path) -> Option<Previous> {
    let file = open_private(&updates.join("previous").join(FROM)).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_PENDING + 1).read_to_end(&mut bytes).ok()?;
    let previous: Previous = serde_json::from_slice(&bytes).ok()?;
    infraternal_plugin_api::release_version::channel(&previous.version).map(|_| previous)
}

/// Read the D295 undo target version from `previous/from.json`, if present and valid.
pub(crate) fn read_from_version(updates: &Path) -> Option<String> {
    read_from(updates).map(|previous| previous.version)
}

/// What a manual roll back would restore: the previous version, and when its database copy was taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackPlan {
    /// The version that would run again.
    pub to_version: String,
    /// When the D295 database copy was taken (Unix seconds). Everything written after it is lost.
    pub copy_taken_at: i64,
    /// Opaque identity of the database snapshot this plan would restore.
    pub copy_id: String,
}

/// What a manual roll back of the committed update would do now, or `None` when there is nothing to go
/// back to: no kept image or database copy, a switch still in flight, or the kept version is the running one.
///
/// D295 keeps `previous/` (the old image and one database copy) until the next update, "for a manual
/// roll back" ([`commit`]). This is where that promise is read.
#[must_use]
pub fn rollback_plan(data: &Path, current: &str, artifact: &str) -> Option<RollbackPlan> {
    let updates = data.join("updates");
    if in_flight(data) {
        return None;
    }
    let previous = read_from(&updates)?;
    if previous.version == current {
        return None;
    }
    open_private(&updates.join("previous").join(artifact)).ok()?;
    let copy = std::fs::metadata(updates.join("previous").join(DATABASE)).ok()?;
    let taken = copy
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(RollbackPlan {
        to_version: previous.version,
        copy_taken_at: i64::try_from(taken.as_secs()).ok()?,
        copy_id: copy_identity(&copy),
    })
}

/// Identify a snapshot without reading its database pages into a status request.
fn copy_identity(metadata: &std::fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt as _;
    let identity = format!(
        "{}:{}:{}:{}:{}",
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
    );
    hex(&Sha256::digest(identity.as_bytes()))
}

/// Begin the owner's roll back of the committed update: mark phase [`Phase::Rollback`] (reason [`MANUAL`]) and
/// return what the running release needs to exec the previous one warm. The previous release then restores
/// the database copy at its own start, records the update as undone and pauses this version, exactly as
/// after a failed health check ([`resume`]).
///
/// The boot pointer moves to the previous release first (a hard link of its image under `releases/`, so a
/// later update replacing `previous/` cannot leave `current` dangling): a cold start after the undo must run
/// the version the owner chose. `own_sha256` is the SHA-256 of the running image. A refused exec is undone
/// with [`cancel_manual_rollback`]. `authorize` checks the actual target and current caller
/// with the update lock held after hashing and again before moving the boot pointer,
/// so authority lost while copying the previous web build stops the rollback.
/// # Errors
/// Nothing to go back to, a switch in flight, or the marker or pointer could not be saved.
pub fn begin_manual_rollback(
    data: &Path,
    artifact: &str,
    current: &str,
    own_sha256: &str,
    mut authorize: impl FnMut(&str, &str) -> Result<(), &'static str>,
) -> Result<Undo, &'static str> {
    let updates = data.join("updates");
    let lock = Locked::open(&updates)?;
    if in_flight(data) {
        return Err("an update switch has not finished");
    }
    let previous = read_from(&updates)
        .filter(|p| p.version != current)
        .ok_or("there is no earlier version to go back to")?;
    let image = updates.join("previous").join(artifact);
    let sha256 = digest(&open_private(&image)?)?;
    let copy = std::fs::metadata(updates.join("previous").join(DATABASE))
        .map_err(|_| "the earlier database copy could not be read")?;
    let copy_id = copy_identity(&copy);
    authorize(&previous.version, &copy_id)?;
    let saved = "the earlier version could not be prepared";
    // The pointer: releases/<previous>/<image> is a hard link of the kept image.
    let releases = updates.join("releases");
    private_folder(&releases).map_err(|()| saved)?;
    let folder = releases.join(&previous.version);
    remove_entry(&lock, &folder)?;
    private_folder(&folder).map_err(|()| saved)?;
    std::fs::hard_link(&image, folder.join(artifact)).map_err(|_| saved)?;
    // Its web build too, when it was kept, so the previous release serves its own (#211 S6).
    let kept_web = updates.join("previous").join(crate::web::FOLDER);
    if std::fs::symlink_metadata(&kept_web).is_ok_and(|metadata| metadata.is_dir()) {
        crate::web::mirror(&kept_web, &folder.join(crate::web::FOLDER))?;
    }
    sync(&folder).map_err(|()| saved)?;
    authorize(&previous.version, &copy_id)?;
    point_current(&lock, &previous.version)?;
    let pending = Pending {
        phase: Phase::Rollback,
        from_version: previous.version.clone(),
        from_sha256: sha256.clone(),
        from_path: previous.path.clone(),
        to_version: current.to_owned(),
        to_sha256: own_sha256.to_owned(),
        ca_warm: false,
        started: now(),
        reason: Some(MANUAL.to_owned()),
        undo_attempts: 0,
        forward_audit: None,
        sessions: Vec::new(),
    };
    if let Err(reason) = write_pending(&lock, &pending) {
        let _ = point_current(&lock, current);
        return Err(reason);
    }
    Ok(Undo {
        image,
        sha256,
        path: previous.path,
    })
}

/// Take a manual roll back back after the exec was refused: remove the marker and point the boot
/// pointer at the running version again. The running release keeps serving, as before.
/// # Errors
/// The folder could not be cleaned up.
pub fn cancel_manual_rollback(data: &Path, current: &str) -> Result<(), &'static str> {
    let lock = Locked::open(&data.join("updates"))?;
    remove_pending(&lock)?;
    point_current(&lock, current)
}

/// Point `current` at `releases/<version>` (atomic rename of a new symlink, then a flush).
pub(crate) fn point_current(lock: &Locked, version: &str) -> Result<(), &'static str> {
    let saved = "the boot pointer could not be saved";
    let updates = lock.directory();
    let temporary = updates.join("current.tmp");
    let _ = std::fs::remove_file(&temporary);
    std::os::unix::fs::symlink(Path::new("releases").join(version), &temporary)
        .map_err(|_| saved)?;
    std::fs::rename(&temporary, updates.join("current")).map_err(|_| saved)?;
    lock.sync()
}

/// Publish only when the boot pointer and its image match the serving process.
/// Wait for the updater's lock before checking both so startup can repair the CLI during a check.
/// # Errors
/// The lock stayed busy, the updates folder is unsafe, or the publication task failed.
pub async fn with_running_boot_image(
    data: &Path,
    version: &str,
    artifact: &str,
    running_image: &Path,
    publish: impl FnOnce() + Send + 'static,
) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt as _;
    if infraternal_plugin_api::release_version::channel(version).is_none() {
        return Ok(());
    }
    let updates = data.join("updates");
    let target = Path::new("releases").join(version);
    let points_here = || std::fs::read_link(updates.join("current")).as_ref().ok() == Some(&target);
    if !points_here() {
        return Ok(());
    }
    // Give an in-progress update check its normal deadline while keeping this wait cancellable.
    let lock = tokio::time::timeout(crate::update::CHECK_LIMIT, Locked::wait(&updates))
        .await
        .map_err(|_| "the update lock stayed busy during CLI repair")??;
    if !points_here() {
        return Ok(());
    }
    let boot_image = updates.join(target).join(artifact);
    let running_image = running_image.to_owned();
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let (Ok(boot), Ok(running)) = (open_private(&boot_image), File::open(running_image)) else {
            return;
        };
        let (Ok(boot_metadata), Ok(running_metadata)) = (boot.metadata(), running.metadata())
        else {
            return;
        };
        let same_inode = (boot_metadata.dev(), boot_metadata.ino())
            == (running_metadata.dev(), running_metadata.ino());
        // A warm exec runs from a sealed copy, so identical bytes can have different inodes.
        if same_inode
            || (boot_metadata.len() == running_metadata.len()
                && digest(&boot)
                    .is_ok_and(|expected| digest(&running).is_ok_and(|actual| expected == actual)))
        {
            publish();
        }
    })
    .await
    .map_err(|_| "the CLI repair task did not finish")
}

/// SHA-256 of everything in `file`, as lowercase hex, read with positional reads.
/// # Errors
/// The file could not be read.
pub fn digest(file: &File) -> Result<String, &'static str> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    let mut offset = 0u64;
    loop {
        let count = std::os::unix::fs::FileExt::read_at(file, &mut buffer, offset)
            .map_err(|_| "the release image could not be read")?;
        if count == 0 {
            return Ok(hex(&hasher.finalize()));
        }
        hasher.update(&buffer[..count]);
        offset += count as u64;
    }
}

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// An [`Applied`] record stamped now.
fn record(version: &str, outcome: &str, reason: Option<&str>) -> Applied {
    Applied {
        version: version.to_owned(),
        outcome: outcome.to_owned(),
        reason: reason.map(str::to_owned),
        at: now(),
    }
}

/// Read `pending.json`: a private regular file of ours, bounded; `None` if absent or bad.
fn read_pending(updates: &Path) -> Option<Pending> {
    let file = open_private(&updates.join(PENDING)).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_PENDING + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_PENDING {
        return None;
    }
    let pending: Pending = serde_json::from_slice(&bytes).ok()?;
    // Versions become folder names: only the release grammar (no separators) is accepted.
    let valid = |version: &str| infraternal_plugin_api::release_version::channel(version).is_some();
    (valid(&pending.from_version) && valid(&pending.to_version)).then_some(pending)
}

/// Replace `pending.json` atomically (private temporary file, flush, rename, flush folder).
fn write_pending(lock: &Locked, pending: &Pending) -> Result<(), &'static str> {
    write_private_marker(
        lock,
        PENDING,
        pending,
        "the update marker could not be saved",
    )
}

/// Publish a private JSON marker before its dependent file changes can begin.
fn write_private_marker(
    lock: &Locked,
    name: &str,
    value: &impl Serialize,
    saved: &'static str,
) -> Result<(), &'static str> {
    let updates = lock.directory();
    let temporary = updates.join(format!("{name}.tmp"));
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|_| saved)?;
    let bytes = serde_json::to_vec(value).map_err(|_| saved)?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| saved)?;
    std::fs::rename(&temporary, updates.join(name)).map_err(|_| saved)?;
    lock.sync()
}

/// Remove `pending.json` (if present) and flush the folder.
fn remove_pending(lock: &Locked) -> Result<(), &'static str> {
    match std::fs::remove_file(lock.directory().join(PENDING)) {
        Ok(()) => lock.sync(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("the update marker could not be removed"),
    }
}

/// Put the D295 database copy back as the server's database, before anything opens it.
///
/// The copy is written to a private temporary file, flushed and renamed over the
/// database; the old WAL and shared-memory files are removed first, since they belong
/// to the database being replaced. The copy itself is kept (a later manual roll back,
/// or a second failure, can use it again). `before_swap` sees the live database and
/// the flushed private copy just before the swap (see [`resume_with`]); it runs once
/// per attempt and cannot fail the restore.
fn restore_database(
    data: &Path,
    copy: &Path,
    before_swap: impl FnOnce(&Path, &Path),
) -> Result<(), &'static str> {
    let failed = "the database copy could not be restored";
    let mut source = open_private(copy).map_err(|_| failed)?;
    let temporary = data.join("infraternal.sqlite.restore");
    let _ = std::fs::remove_file(&temporary);
    let mut target = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|_| failed)?;
    std::io::copy(&mut source, &mut target).map_err(|_| failed)?;
    target.sync_all().map_err(|_| failed)?;
    drop(target);
    before_swap(&data.join(DATABASE), &temporary);
    for suffix in ["-wal", "-shm"] {
        match std::fs::remove_file(data.join(format!("{DATABASE}{suffix}"))) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(failed),
        }
    }
    std::fs::rename(&temporary, data.join(DATABASE)).map_err(|_| failed)?;
    sync(data).map_err(|()| failed)
}

/// Create `path` as a private (0700) folder if it is missing, and check it is one.
#[allow(clippy::verbose_bit_mask)]
fn private_folder(path: &Path) -> Result<(), ()> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(()),
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| ())?;
    (metadata.is_dir()
        && metadata.uid() == nix::unistd::geteuid().as_raw()
        && metadata.mode() & 0o077 == 0)
        .then_some(())
        .ok_or(())
}

/// Remove `path` without following it: moved aside to a `retired-*` name first (which
/// the S3 sweep deletes if this is interrupted), then deleted.
fn remove_entry(lock: &Locked, path: &Path) -> Result<(), &'static str> {
    let failed = "an old release could not be removed";
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    let retired = lock
        .directory()
        .join(format!("retired-{}", uuid::Uuid::new_v4().hyphenated()));
    std::fs::rename(path, &retired).map_err(|_| failed)?;
    let removed = if metadata.is_dir() {
        std::fs::remove_dir_all(&retired)
    } else {
        std::fs::remove_file(&retired)
    };
    removed.map_err(|_| failed)?;
    lock.sync()
}

/// Flush the folder `path` so renames and unlinks inside it survive a crash (D16).
pub(crate) fn sync_dir(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}

/// Flush the folder `path` so renames inside it survive a crash.
fn sync(path: &Path) -> Result<(), ()> {
    sync_dir(path).map_err(|_| ())
}

/// Unit tests for install, the marker, resume, commit and undo.
#[cfg(test)]
#[path = "apply_tests.rs"]
mod tests;
