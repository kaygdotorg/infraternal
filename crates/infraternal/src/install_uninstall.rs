//! `server uninstall`: take away what a system `server init` made, as init's record names it
//! (#1064).
//!
//! Init writes [`RECORD_NAME`] into `/var/lib/infraternal` (root, `0600`) before its first change
//! that the record covers ([`record_init`]): the unit files of the hardened set it writes, whether
//! it set up the server's host firewall role, and whether it published the system command. A
//! rerun adds to the record and never drops a name, so whatever any init made stays covered.
//!
//! Uninstall removes only what the record names AND what is still ours when it looks:
//!
//! - a unit file only while its first line is init's marker (`units::ours`); a hand-written file
//!   at a recorded name stays;
//! - the host firewall's server role through the same step `server init --host-firewall-off`
//!   uses, which removes the shared table and its loader only when no agent policy remains;
//! - the command copy, `infraternal.previous`, the `PATH` link and the copy's folder by the rules
//!   of `install::cli` ([`super::cli::plan_removal`]): a copy a later server update published is
//!   still the server's and goes, a link someone pointed elsewhere and a file at the link's path
//!   stay.
//!
//! Every check runs before the first change. The record itself goes last, so a run that stops
//! half way is finished by running it again. The server's data, root's releases and the two
//! service accounts stay: they hold what an operator may still want, and are named in the
//! result so they can be removed by hand.

use super::{InstallError, cli, units};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// The record's file name in `/var/lib/infraternal`.
pub(crate) const RECORD_NAME: &str = "server-install.json";

/// The most bytes a record may hold; a real one is well under a kilobyte.
const RECORD_LIMIT: u64 = 64 * 1024;

/// What a system `server init` made, written by [`record_init`] and read by [`uninstall_with`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    /// The unit files init wrote, by name. Only names in `units::UNITS` are ever acted on.
    pub(crate) units: BTreeSet<String>,
    /// Whether init set up the server's host firewall role.
    pub(crate) firewall: bool,
    /// Whether init published the system command (`install::cli`).
    pub(crate) command: bool,
}

impl Record {
    /// This record with everything `other` names added.
    fn union(mut self, other: &Self) -> Self {
        self.units.extend(other.units.iter().cloned());
        self.firewall |= other.firewall;
        self.command |= other.command;
        self
    }
}

/// `/var/lib/infraternal`, or a Linux test's scratch base (`TEST_SEED_BASE`).
pub(crate) fn system_base() -> PathBuf {
    #[cfg(test)]
    if let Some(base) = super::TEST_SEED_BASE.with_borrow(Clone::clone) {
        return base;
    }
    PathBuf::from(units::BASE)
}

/// Read the record in `base`, or `None` when there is none. It must be a regular file (never a
/// link) that `owner` (root) owns and no one else can read or write.
///
/// # Errors
/// A plain sentence: the record is not such a file, is too large, or can't be read or parsed.
pub(crate) fn read_record(base: &Path, owner: u32) -> Result<Option<Record>, String> {
    let path = base.join(RECORD_NAME);
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("could not open {}: {error}", path.display())),
    };
    let metadata = file
        .metadata()
        .map_err(|error| format!("could not inspect {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not a private file of root's, so it isn't the record server init wrote",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(RECORD_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > RECORD_LIMIT {
        return Err(format!("{} is too large to be a record", path.display()));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| format!("{} can't be read as a record: {error}", path.display()))
}

/// Add `made` to the record in `base`, owned by `owner`: a private file written beside its
/// final name, synced, renamed into place, then the folder synced. Init calls this before the
/// first change the record covers, so a run that stops later is still recorded.
///
/// # Errors
/// [`InstallError::Hardened`] when the record there can't be read, or the new one can't be
/// written; init stops before the change.
pub(crate) fn record_init(base: &Path, owner: u32, made: &Record) -> Result<(), InstallError> {
    let stop = |why: String| {
        InstallError::Hardened(format!(
            "{why}; server init stopped before changing the host firewall or any unit."
        ))
    };
    let record = read_record(base, owner)
        .map_err(stop)?
        .unwrap_or_default()
        .union(made);
    let bytes = serde_json::to_vec_pretty(&record)
        .map_err(|error| stop(format!("could not write the install record: {error}")))?;
    write_private(base, &bytes).map_err(|error| {
        stop(format!(
            "could not write {}: {error}",
            base.join(RECORD_NAME).display()
        ))
    })
}

/// Write `bytes` as the record in `base`, `0600`, through a fresh temporary file.
fn write_private(base: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = base.join(format!(".{RECORD_NAME}.{}", uuid::Uuid::new_v4().simple()));
    let result = write_and_rename(base, &temporary, bytes);
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// [`write_private`]'s steps: `temporary` made fresh (`0600`, never through a link), written,
/// synced, renamed over the record, then `base` synced.
fn write_and_rename(base: &Path, temporary: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(temporary, base.join(RECORD_NAME))?;
    fs::File::open(base)?.sync_all()
}

/// Where and how [`uninstall_with`] works: the real system ([`run`]) or a test's scratch
/// folders and stand-in commands.
pub(crate) struct Context<'a> {
    /// The folder holding the record: `/var/lib/infraternal`.
    pub(crate) base: PathBuf,
    /// The system unit folder: `/etc/systemd/system`.
    pub(crate) unit_dir: PathBuf,
    /// The account the record must belong to: root.
    pub(crate) owner: u32,
    /// Where the system command lives.
    pub(crate) cli: cli::Layout<'a>,
    /// Run one `systemctl` command; `Ok(false)` when it ran and failed.
    pub(crate) systemctl: &'a mut dyn FnMut(&[&str]) -> Result<bool, InstallError>,
    /// Clear the server's host firewall role; returns the sentence it reports.
    pub(crate) clear_firewall: &'a dyn Fn() -> Result<String, String>,
}

/// What [`uninstall_with`] did, or would do in a dry run.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// One line per thing removed (or, in a dry run, that would be).
    pub(crate) removed: Vec<String>,
    /// One sentence per thing found that stays, and why.
    pub(crate) kept: Vec<String>,
}

/// The sentence that closes every result: what uninstall never removes.
pub(crate) fn left_in_place() -> String {
    format!(
        "The server's data in {}, root's releases in {}/releases and the accounts {} and {} \
         stay; remove them by hand when you no longer need them.",
        units::SERVER_DATA,
        units::BASE,
        units::SERVER_ACCOUNT,
        units::WEB_ACCOUNT
    )
}

/// Remove what init's record in `context.base` names and is still ours (see the module docs),
/// or, with `dry_run`, say what would go and change nothing.
///
/// # Errors
/// [`InstallError::Hardened`]: there is no record, it can't be trusted, a check refused before
/// any change, or a step failed (the record then stays, and a rerun finishes the rest).
pub(crate) fn uninstall_with(
    context: &mut Context<'_>,
    dry_run: bool,
) -> Result<Outcome, InstallError> {
    let record_path = context.base.join(RECORD_NAME);
    let record = read_record(&context.base, context.owner)
        .map_err(|why| InstallError::Hardened(format!("{why}; server uninstall changed nothing.")))?
        .ok_or_else(|| {
            InstallError::Hardened(format!(
                "{} is not there, so no server install is recorded and server uninstall has \
                 nothing it may remove; nothing was changed.",
                record_path.display()
            ))
        })?;
    let mut outcome = Outcome::default();
    let mut unit_files = Vec::new();
    for name in &record.units {
        let Some(&known) = units::UNITS.iter().find(|known| **known == name.as_str()) else {
            outcome.kept.push(format!(
                "the recorded unit {name} is not one server init writes, so it is left alone"
            ));
            continue;
        };
        let path = context.unit_dir.join(known);
        match super::read_unit_file(&path)? {
            Some(bytes) if units::ours(&bytes) => unit_files.push((known, path)),
            Some(_) => outcome.kept.push(format!(
                "{} stays: server init did not write it",
                path.display()
            )),
            None => {}
        }
    }
    let mut command = if record.command {
        Some(cli::plan_removal(&context.cli)?)
    } else {
        None
    };
    if dry_run {
        outcome.removed.extend(
            unit_files
                .iter()
                .map(|(_, path)| path.display().to_string()),
        );
        if record.firewall {
            outcome
                .removed
                .push("the server's host firewall role".to_owned());
        }
        if let Some(command) = &command {
            outcome.removed.extend(command.planned());
            outcome.kept.extend(command.kept.iter().cloned());
        }
        outcome.removed.push(record_path.display().to_string());
        return Ok(outcome);
    }

    for (name, _) in &unit_files {
        // A unit systemd no longer knows can't be disabled; its file goes either way, as init
        // does with the units it no longer needs.
        let _ = (context.systemctl)(&["disable", "--now", *name]);
    }
    for (_, path) in &unit_files {
        match fs::remove_file(path) {
            Ok(()) => outcome.removed.push(path.display().to_string()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(InstallError::Io(error)),
        }
    }
    if !unit_files.is_empty() && !(context.systemctl)(&["daemon-reload"])? {
        return Err(InstallError::Systemctl);
    }
    if record.firewall {
        let report = (context.clear_firewall)().map_err(|why| {
            InstallError::Hardened(format!(
                "the server's host firewall role could not be cleared: {why}; server uninstall \
                 stopped, and running it again finishes the rest."
            ))
        })?;
        outcome.removed.push(format!(
            "the server's host firewall role ({})",
            report.trim()
        ));
    }
    if let Some(command) = &mut command {
        outcome.removed.extend(cli::remove(&context.cli, command)?);
        outcome.kept.append(&mut command.kept);
    }
    match fs::remove_file(&record_path) {
        Ok(()) => outcome.removed.push(record_path.display().to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(InstallError::Io(error)),
    }
    Ok(outcome)
}

/// `server uninstall` on the real system, as root: [`uninstall_with`] with `/var/lib/infraternal`,
/// `/etc/systemd/system`, `/` and the real `systemctl` and firewall step.
///
/// # Errors
/// Not root, no `systemctl`, or [`uninstall_with`]'s refusals and failures.
pub(crate) fn run(dry_run: bool) -> Result<Outcome, InstallError> {
    if !dry_run && !nix::unistd::geteuid().is_root() {
        return Err(InstallError::Hardened(
            "server uninstall needs root; run sudo infraternal server uninstall. Nothing was \
             changed."
                .to_owned(),
        ));
    }
    let systemctl = super::systemctl_program()?;
    let mut run_systemctl = |arguments: &[&str]| -> Result<bool, InstallError> {
        Ok(super::systemctl_command(&systemctl)
            .args(arguments)
            .status()
            .map_err(InstallError::Io)?
            .success())
    };
    let clear = || {
        infraternal_plugin_mesh::host_firewall::clear_role_from_config(
            infraternal_plugin_mesh::host_firewall::PolicyRole::Server,
        )
        .map_err(|error| error.to_string())
    };
    uninstall_with(
        &mut Context {
            base: system_base(),
            unit_dir: super::system_unit_dir(),
            owner: 0,
            cli: cli::Layout::system(),
            systemctl: &mut run_systemctl,
            clear_firewall: &clear,
        },
        dry_run,
    )
}

/// Uninstall against scratch folders: what is removed, what stays and why, and that nothing
/// changes before a refusal.
#[cfg(test)]
#[path = "install_uninstall_tests.rs"]
mod tests;
