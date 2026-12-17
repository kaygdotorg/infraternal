//! `uninstall --server`: take away what a system `server init` made, as init's record names it
//! (#1064).
//!
//! Init writes [`RECORD_NAME`] into `/var/lib/infraternal` (root, `0600`) before its first change
//! that the record covers ([`record_init`]): the unit files of the hardened set it writes, whether
//! it set up the server's host firewall role, and whether it published the system command. A
//! rerun adds to the record and never drops a name, so whatever any init made stays covered.
//!
//! Uninstall removes only what the record names AND what is still ours when it looks:
//!
//! - a unit file only while it is a regular file root alone can change whose first line is
//!   init's marker (`units::ours`); a hand-written file, a masked unit (a link to `/dev/null`) or
//!   any other link at a recorded name stays, and the result says why;
//! - the host firewall's server role through the same step `server init --host-firewall-off`
//!   uses, which removes the shared table and its loader only when no infraternal agent policy
//!   remains;
//! - the command copy, `infraternal.previous`, the `PATH` link and the copy's folder by the rules
//!   of `install::cli` ([`super::cli::plan_removal`]), unless an infraternal agent on this device
//!   still uses them ([`command_still_needed`]). Then they stay and the record is rewritten to
//!   name only the command, so running uninstall again after the infraternal agent is gone
//!   finishes it.
//!
//! Every folder is walked from `/` and held open as a trusted `pinned::Folder` (a real folder,
//! root's, that group and others can't write). Every file is opened through its held folder
//! without following a link and checked on the open handle (kind, owner, mode, size). Every
//! removal checks again, through the held folder, that the name is still the file that was
//! checked (device and inode), removes it relative to that folder and syncs the folder.
//!
//! Every check that can refuse runs before the first change. Units are stopped triggers first
//! (`.path`, `.socket`) so nothing starts a service again while it is being stopped, and a
//! `systemctl` failure stops uninstall before the files go. The command is inspected again after
//! the units are stopped, so an automatic update that finished in between is seen. The record
//! itself goes last, so a run that stops half way is finished by running it again. The server's
//! data, root's releases and the two service accounts stay: they hold what an operator may still
//! want, and are named in the result so they can be removed by hand.

use super::{InstallError, cli, units};
use crate::up::pinned::{self, Folder};
use infraternal_plugin_release::cli_link::CliPaths;
use nix::errno::Errno;
use nix::fcntl::{OFlag, openat};
use nix::libc;
use nix::sys::stat::{Mode, fstat};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// The record's file name in `/var/lib/infraternal`.
pub(crate) const RECORD_NAME: &str = "server-install.json";

/// The most bytes a record may hold; a real one is well under a kilobyte.
const RECORD_LIMIT: u64 = 64 * 1024;

/// The most bytes a unit file uninstall reads may hold; init's are well under a kilobyte.
const UNIT_LIMIT: u64 = 64 * 1024;

/// The infraternal agent's system unit (`up --system`). While it is installed, the command on
/// `PATH` it uses may be the server's copy, so uninstall leaves the copy and its link.
const AGENT_UNIT: &str = "infraternal-agent.service";

/// A file's device and inode, the identity a removal checks again first.
type Identity = (libc::dev_t, libc::ino_t);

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

/// `path` without its leading `/`, to walk it from a held root.
fn relative(path: &str) -> &str {
    path.trim_start_matches('/')
}

/// What [`open_at`] found at one name in a held folder.
enum Found {
    /// Nothing is there.
    Missing,
    /// A link: a masked unit (a link to `/dev/null`), or a file kept somewhere else.
    Link,
    /// Something that is neither a link nor a regular file, such as a folder.
    Other,
    /// A regular file another account owns or may change, or larger than the limit.
    Untrusted,
    /// A regular file `owner` alone controls: its bytes and its identity.
    File {
        /// Everything in it, at most the limit.
        bytes: Vec<u8>,
        /// Its device and inode, checked again before it is removed.
        identity: Identity,
    },
}

/// Open `name` in `folder` without following a link and read it, deciding from the open handle:
/// a regular file `owner` owns, none of whose `forbidden` mode bits are set, of at most `limit`
/// bytes. The name is looked at first, so a link or another kind is named as such and never
/// opened; `O_NONBLOCK` keeps a pipe swapped in between from hanging the read.
///
/// # Errors
/// The entry can't be inspected, opened or read.
fn open_at(
    folder: &Folder,
    name: &str,
    owner: u32,
    forbidden: libc::mode_t,
    limit: u64,
) -> io::Result<Found> {
    let Some(stat) = pinned::stat_at(folder, name)? else {
        return Ok(Found::Missing);
    };
    if pinned::is(&stat, libc::S_IFLNK) {
        return Ok(Found::Link);
    }
    if !pinned::is(&stat, libc::S_IFREG) {
        return Ok(Found::Other);
    }
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    let fd = match openat(&folder.fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => return Ok(Found::Missing),
        Err(Errno::ELOOP) => return Ok(Found::Link),
        Err(errno) => return Err(errno.into()),
    };
    let stat = fstat(&fd)?;
    if !pinned::is(&stat, libc::S_IFREG) {
        return Ok(Found::Other);
    }
    if stat.st_uid != owner
        || stat.st_mode & forbidden != 0
        || u64::try_from(stat.st_size).unwrap_or(u64::MAX) > limit
    {
        return Ok(Found::Untrusted);
    }
    let mut bytes = Vec::new();
    File::from(fd).take(limit + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Ok(Found::Untrusted);
    }
    Ok(Found::File {
        bytes,
        identity: (stat.st_dev, stat.st_ino),
    })
}

/// Remove `name` from `folder` only while it is still the file checked as `identity`, relative
/// to the held folder. `Ok(false)` when it is gone or is something else now; the caller syncs
/// the folder once its removals are done.
///
/// # Errors
/// The entry can't be inspected or removed.
fn unlink_same(folder: &Folder, name: &str, identity: Identity) -> io::Result<bool> {
    match pinned::stat_at(folder, name)? {
        Some(stat) if (stat.st_dev, stat.st_ino) == identity => {
            rustix::fs::unlinkat(&folder.fd, name, rustix::fs::AtFlags::empty())?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Read the record in the held `base`, or `None` when there is none, with its identity. It
/// must be a regular file (never a link) that `owner` (root) owns and no one else can read or
/// write, of at most [`RECORD_LIMIT`] bytes, holding exactly a [`Record`].
///
/// # Errors
/// A plain sentence: the record is not such a file, or can't be read or parsed.
pub(crate) fn read_record_at(
    base: &Folder,
    owner: u32,
) -> Result<Option<(Record, Identity)>, String> {
    let path = base.path.join(RECORD_NAME);
    let found = open_at(base, RECORD_NAME, owner, 0o077, RECORD_LIMIT)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let (bytes, identity) = match found {
        Found::Missing => return Ok(None),
        Found::Link | Found::Other | Found::Untrusted => {
            return Err(format!(
                "{} is not a private file of root's, so it isn't the record server init wrote",
                path.display()
            ));
        }
        Found::File { bytes, identity } => (bytes, identity),
    };
    serde_json::from_slice(&bytes)
        .map(|record| Some((record, identity)))
        .map_err(|error| format!("{} can't be read as a record: {error}", path.display()))
}

/// Add `made` to the record in `base`, owned by `owner`: `base` is held as a trusted folder,
/// the record read through it, and the new one written beside its final name, synced, renamed
/// into place, then the folder synced. Init calls this before the first change the record
/// covers, so a run that stops later is still recorded.
///
/// # Errors
/// [`InstallError::Hardened`] when `base` or the record there can't be trusted or read, or the
/// new one can't be written; init stops before the change.
pub(crate) fn record_init(base: &Path, owner: u32, made: &Record) -> Result<(), InstallError> {
    let stop = |why: String| {
        InstallError::Hardened(format!(
            "{why}; server init stopped before changing the host firewall or any unit."
        ))
    };
    let folder = pinned::open_root(base, owner)
        .map_err(|error| stop(format!("could not use {}: {error}", base.display())))?;
    let record = read_record_at(&folder, owner)
        .map_err(stop)?
        .map_or_else(Record::default, |(record, _)| record)
        .union(made);
    write_record(&folder, &record).map_err(|error| {
        stop(format!(
            "could not write {}: {error}",
            folder.path.join(RECORD_NAME).display()
        ))
    })
}

/// Write `record` as [`RECORD_NAME`] in the held `base`, `0600`, through a fresh temporary file
/// made there, synced and renamed over the record, then the folder synced. The temporary file
/// is removed when a step fails.
fn write_record(base: &Folder, record: &Record) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(record).map_err(io::Error::other)?;
    let temporary = format!(".{RECORD_NAME}.{}", uuid::Uuid::new_v4().simple());
    let result = write_and_rename(base, &temporary, &bytes);
    if result.is_err() {
        let _ = rustix::fs::unlinkat(&base.fd, temporary.as_str(), rustix::fs::AtFlags::empty());
    }
    result
}

/// [`write_record`]'s steps: `temporary` made fresh in `base` (`0600`, never through a link),
/// written, synced, renamed over the record, then `base` synced.
fn write_and_rename(base: &Folder, temporary: &str, bytes: &[u8]) -> io::Result<()> {
    let flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let fd = openat(&base.fd, temporary, flags, Mode::from_bits_truncate(0o600))?;
    let mut file = File::from(fd);
    file.write_all(bytes)?;
    file.sync_all()?;
    rustix::fs::renameat(&base.fd, temporary, &base.fd, RECORD_NAME)?;
    rustix::fs::fsync(&base.fd)?;
    Ok(())
}

/// Where and how [`uninstall_with`] works: the real system ([`run`]) or a test's scratch root
/// and stand-in commands. The record folder (`/var/lib/infraternal`), the unit folder
/// (`/etc/systemd/system`) and the command's folders are all walked from `cli.root`.
pub(crate) struct Context<'a> {
    /// The root (`/`) and the account everything must belong to (root).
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
    /// The command copy stays only because an infraternal agent on this device still uses it,
    /// and the record now names only the command (in a dry run: would). `uninstall --all`'s review
    /// uses it to say the copy goes too there, since `--all` removes the infraternal agent
    /// first (#1126).
    pub(crate) command_waits: bool,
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

/// The order units are stopped in: what starts a service (`.path`, `.socket`) before the
/// service, so a trigger can't start it again while it is being stopped. Unit names are
/// exact and lower case (`units::UNITS`), so the part after the last dot is the unit type.
fn stop_order(name: &str) -> u8 {
    let trigger = matches!(name.rsplit_once('.'), Some((_, "path" | "socket")));
    u8::from(!trigger)
}

/// Why an infraternal agent on this device still needs the command copy and its `PATH` link,
/// or `None` when nothing does (#1064 review P1-1). Two things use them:
///
/// - the infraternal agent's own unit ([`AGENT_UNIT`]): `up --system` accepts the server's
///   `/usr/local/bin/infraternal` link to the copy as its command on `PATH`;
/// - the host firewall's boot unit, when `check_firewall` is set: while an infraternal agent
///   policy remains, clearing the server's role leaves the shared loader, which runs the copy
///   (`up` keeps the server's own unit for that). One whose bytes can't be read is taken to
///   need the copy, since removing it could leave input open at the next boot.
///
/// # Errors
/// A unit can't be inspected or read.
fn command_still_needed(
    unit_folder: Option<&Folder>,
    owner: u32,
    check_firewall: bool,
) -> io::Result<Option<String>> {
    let Some(folder) = unit_folder else {
        return Ok(None);
    };
    if pinned::stat_at(folder, AGENT_UNIT)?.is_some() {
        return Ok(Some(format!(
            "the infraternal agent is installed on this device ({}), and the command on its \
             PATH is this copy",
            folder.path.join(AGENT_UNIT).display()
        )));
    }
    if !check_firewall {
        return Ok(None);
    }
    let shown = folder.path.join(super::FIREWALL_SERVICE);
    let copy = CliPaths::system().active();
    let runs_copy = match open_at(folder, super::FIREWALL_SERVICE, owner, 0o022, UNIT_LIMIT)? {
        Found::Missing => false,
        Found::File { bytes, .. } => bytes
            .windows(copy.as_os_str().len())
            .any(|window| window == copy.as_os_str().as_encoded_bytes()),
        Found::Link | Found::Other | Found::Untrusted => true,
    };
    Ok(runs_copy.then(|| {
        format!(
            "the host firewall unit {} still loads the infraternal agent's policy at boot with \
             this copy",
            shown.display()
        )
    }))
}

/// The sentence for a command copy kept because `reason` still needs it.
fn command_kept(reason: &str) -> String {
    format!(
        "The infraternal command's copy in {} and the link {} stay: {reason}. Run sudo \
         infraternal uninstall --server again after removing the infraternal agent to remove \
         them; sudo infraternal uninstall --all removes the infraternal agent first, then all \
         of this.",
        CliPaths::system().lib_dir.display(),
        CliPaths::system().path_link.display()
    )
}

/// The error for a folder uninstall would work through that can't be trusted, or can't be
/// opened; nothing has changed yet when it is returned.
fn refused(what: &str, error: &io::Error) -> InstallError {
    InstallError::Hardened(match pinned::untrusted_path(error) {
        Some(path) => format!(
            "{} is a link, or an account other than root can change it, so uninstall --server \
             won't remove anything through it; nothing was changed.",
            path.display()
        ),
        None => format!(
            "could not open {what}: {error}; uninstall --server stopped before changing anything."
        ),
    })
}

/// One unit file [`uninstall_with`] found at a recorded name and will stop and remove.
struct UnitFile {
    /// Its name, one of `units::UNITS`.
    name: &'static str,
    /// Its device and inode when checked.
    identity: Identity,
}

/// Look at each recorded unit name in the held unit folder, stop order first: init's own
/// files go to the returned list, everything else is named in `kept` with the reason.
///
/// # Errors
/// A unit can't be inspected or read.
fn inspect_units(
    folder: &Folder,
    names: &[&'static str],
    owner: u32,
    kept: &mut Vec<String>,
) -> io::Result<Vec<UnitFile>> {
    let mut files = Vec::new();
    for &name in names {
        let shown = folder.path.join(name);
        let shown = shown.display();
        match open_at(folder, name, owner, 0o022, UNIT_LIMIT)? {
            Found::Missing => {}
            Found::Link => kept.push(format!(
                "{shown} stays: it is a link, such as a masked unit, not the file server init \
                 wrote"
            )),
            Found::Other => kept.push(format!(
                "{shown} stays: it is not a regular file, so server init did not write it"
            )),
            Found::Untrusted => kept.push(format!(
                "{shown} stays: it is not a file only root can change, so it isn't the file \
                 server init wrote"
            )),
            Found::File { bytes, identity } if units::ours(&bytes) => {
                files.push(UnitFile { name, identity });
            }
            Found::File { .. } => kept.push(format!("{shown} stays: server init did not write it")),
        }
    }
    Ok(files)
}

/// Remove what init's record under `context.cli.root` names and is still ours (see the module
/// docs), or, with `dry_run`, say what would go and change nothing.
///
/// # Errors
/// [`InstallError::Hardened`]: there is no record, it can't be trusted, a check refused before
/// any change, or a step failed (the record then stays, and a rerun finishes the rest).
pub(crate) fn uninstall_with(
    context: &mut Context<'_>,
    dry_run: bool,
) -> Result<Outcome, InstallError> {
    let owner = context.cli.owner;
    let root = pinned::open_root(context.cli.root, owner).map_err(|error| refused("/", &error))?;
    let no_record = |shown: &Path| {
        InstallError::Hardened(format!(
            "{} is not there, so no server install is recorded and uninstall --server has \
             nothing it may remove; nothing was changed.",
            shown.display()
        ))
    };
    let base_shown = Path::new(units::BASE);
    let base = pinned::walk(&root, relative(units::BASE), owner)
        .map_err(|error| refused(units::BASE, &error))?
        .ok_or_else(|| no_record(&base_shown.join(RECORD_NAME)))?;
    let record_path = base.path.join(RECORD_NAME);
    let (record, record_identity) = read_record_at(&base, owner)
        .map_err(|why| {
            InstallError::Hardened(format!("{why}; uninstall --server changed nothing."))
        })?
        .ok_or_else(|| no_record(&record_path))?;
    let unit_folder = pinned::walk(&root, relative(units::UNIT_DIR), owner)
        .map_err(|error| refused(units::UNIT_DIR, &error))?;

    let mut outcome = Outcome::default();
    let mut names = Vec::new();
    for name in &record.units {
        match units::UNITS.iter().find(|known| **known == name.as_str()) {
            Some(&known) => names.push(known),
            None => outcome.kept.push(format!(
                "the recorded unit {name} is not one server init writes, so it is left alone"
            )),
        }
    }
    names.sort_by_key(|name| (stop_order(name), *name));
    let unit_files = match &unit_folder {
        Some(folder) => inspect_units(folder, &names, owner, &mut outcome.kept)
            .map_err(|error| refused(units::UNIT_DIR, &error))?,
        None => Vec::new(),
    };
    // The command's folders are checked before any change too; a refusal here changes nothing.
    let planned = if record.command {
        Some(cli::plan_removal(&context.cli)?)
    } else {
        None
    };

    if dry_run {
        if let Some(folder) = &unit_folder {
            outcome.removed.extend(
                unit_files
                    .iter()
                    .map(|unit| folder.path.join(unit.name).display().to_string()),
            );
        }
        if record.firewall {
            outcome
                .removed
                .push("the server's host firewall role".to_owned());
        }
        let needed = command_still_needed(unit_folder.as_ref(), owner, !record.firewall)
            .map_err(|error| refused(units::UNIT_DIR, &error))?;
        match (&planned, needed) {
            (Some(_), Some(reason)) => {
                outcome.kept.push(command_kept(&reason));
                outcome.command_waits = true;
            }
            (Some(plan), None) => {
                outcome.removed.extend(plan.planned());
                outcome.kept.extend(plan.kept.iter().cloned());
                outcome.removed.push(record_path.display().to_string());
            }
            (None, _) => outcome.removed.push(record_path.display().to_string()),
        }
        return Ok(outcome);
    }

    for unit in &unit_files {
        if !(context.systemctl)(&["disable", "--now", unit.name])? {
            return Err(InstallError::Hardened(format!(
                "systemctl disable --now {} failed; uninstall --server stopped before removing its \
                 unit files, and running it again finishes the rest.",
                unit.name
            )));
        }
    }
    if let Some(folder) = &unit_folder {
        for unit in &unit_files {
            let shown = folder.path.join(unit.name).display().to_string();
            if unlink_same(folder, unit.name, unit.identity).map_err(InstallError::Io)? {
                outcome.removed.push(shown);
            } else {
                outcome
                    .kept
                    .push(format!("{shown} stays: it changed after it was checked"));
            }
        }
        rustix::fs::fsync(&folder.fd).map_err(|error| InstallError::Io(error.into()))?;
    }
    // Every run that names units reloads, so a rerun after a failed reload still does it.
    if !names.is_empty() && !(context.systemctl)(&["daemon-reload"])? {
        return Err(InstallError::Systemctl);
    }
    if record.firewall {
        let report = (context.clear_firewall)().map_err(|why| {
            InstallError::Hardened(format!(
                "the server's host firewall role could not be cleared: {why}; uninstall --server \
                 stopped, and running it again finishes the rest."
            ))
        })?;
        outcome.removed.push(format!(
            "the server's host firewall role ({})",
            report.trim()
        ));
    }
    let mut command_left = false;
    if record.command {
        let needed =
            command_still_needed(unit_folder.as_ref(), owner, true).map_err(InstallError::Io)?;
        if let Some(reason) = needed {
            outcome.kept.push(command_kept(&reason));
            command_left = true;
        } else {
            // Inspected again now the release helper's units are stopped, so a copy an update
            // replaced since the first look is the one checked and removed (review P2-4).
            let mut removal = cli::plan_removal(&context.cli)?;
            outcome
                .removed
                .extend(cli::remove(&context.cli, &mut removal)?);
            outcome.kept.append(&mut removal.kept);
        }
    }
    finish_record(&base, record_identity, command_left, &mut outcome).map_err(InstallError::Io)?;
    Ok(outcome)
}

/// The record's last step: removed when everything it named is done, or rewritten to name only
/// the command when that stays for an infraternal agent, so a later run removes it. Either way
/// only while it is still the record read at the start; a record changed since (a `server init`
/// that ran meanwhile) stays as it is and is named.
///
/// # Errors
/// The record can't be inspected, removed or written.
fn finish_record(
    base: &Folder,
    identity: Identity,
    command_left: bool,
    outcome: &mut Outcome,
) -> io::Result<()> {
    let shown = base.path.join(RECORD_NAME).display().to_string();
    let same = pinned::stat_at(base, RECORD_NAME)?
        .is_some_and(|stat| (stat.st_dev, stat.st_ino) == identity);
    if !same {
        outcome.kept.push(format!(
            "{shown} stays: it changed while uninstall --server ran, so another server init may \
             have run; run uninstall --server again"
        ));
        return Ok(());
    }
    if command_left {
        let rest = Record {
            command: true,
            ..Record::default()
        };
        write_record(base, &rest)?;
        outcome
            .kept
            .push(format!("{shown} stays, naming only the command now"));
        outcome.command_waits = true;
        return Ok(());
    }
    if unlink_same(base, RECORD_NAME, identity)? {
        rustix::fs::fsync(&base.fd)?;
        outcome.removed.push(shown);
    }
    Ok(())
}

/// `uninstall --server` on the real system, as root: [`uninstall_with`] on `/` with the real
/// `systemctl` and firewall step. Root is checked first in every mode, since even a dry run
/// reads init's record, which only root may read.
///
/// # Errors
/// Not root, no `systemctl`, or [`uninstall_with`]'s refusals and failures.
pub(crate) fn run(dry_run: bool) -> Result<Outcome, InstallError> {
    if !nix::unistd::geteuid().is_root() {
        return Err(InstallError::Hardened(
            "uninstall --server needs root, since only root may read init's record; run sudo \
             infraternal uninstall --server. Nothing was changed."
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
            cli: cli::Layout::system(),
            systemctl: &mut run_systemctl,
            clear_firewall: &clear,
        },
        dry_run,
    )
}

/// Uninstall against scratch roots: what is removed, what stays and why, the order of every
/// step, a rerun after a failure, an infraternal agent beside the server, and that nothing
/// changes before a refusal.
#[cfg(test)]
#[path = "install_uninstall_tests.rs"]
mod tests;
