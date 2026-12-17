//! The `infraternal` command that a system `server init` puts on `PATH` on Linux (#1062, D532).
//!
//! A system server's command on `PATH` uses the release layout that server updates keep
//! ([`cli_link`]): a root-owned `0755` copy of the server binary at
//! `/usr/local/lib/infraternal/infraternal`, linked from `/usr/local/bin/infraternal`.
//! `server init` publishes that same copy instead of linking `/usr/local/bin/infraternal` to
//! the binary it was started from (often an unpacked release such as
//! `/opt/infraternal/infraternal`), for two reasons:
//!
//! - `infraternal up` keeps a command on `PATH` only when it is its own link or this proven copy
//!   (`known_path_link` in `up_install.rs`). A link straight to the running binary looked like an
//!   install `up` didn't make, so the server's own device step stopped and printed commands
//!   that would move the server's own command away (#1062).
//! - Later server updates publish into the same place, so the command on `PATH` follows them.
//!
//! Root runs that copy: the host firewall's boot unit names it (#1063), and every person who
//! types `infraternal` runs it. So it is published only into folders only root can change, and
//! never through a name another account could swap:
//!
//! - [`preflight`] walks both trees, `/usr/local/lib/infraternal` and `/usr/local/bin`, from `/`
//!   with folders held open and no link followed (`up::pinned`, the walk `up` proves the copy
//!   with). Every folder on the way must be root's and not writable by group or others; a copy
//!   already there must be a regular file root alone can change (it is never `chmod`ed into
//!   shape, since a writer that opened it earlier keeps writing); and `/usr/local/bin/infraternal`
//!   must be missing, our link, or a link to one of our releases. Anything else refuses, with a
//!   sentence that names the conflict and says the install stopped. It changes nothing, and the
//!   install runs it before its first change (`plan_firewall` in `install.rs`).
//! - [`publish`] walks the same trees again, making missing folders, re-runs the same checks on
//!   the folders it holds, and does every step relative to them: the copy is staged with
//!   `O_EXCL`, the one it replaces is kept as `infraternal.previous`, and the link is made beside
//!   its final name and renamed into place. A step that fails after the copy was replaced puts the
//!   earlier copy, `infraternal.previous` and the link back as they were, and the install stops.
//!   Publishes take turns: each holds an exclusive lock on `/usr/local/lib/infraternal` from
//!   before it reads what is there until it is done, so one never undoes another's change.
//!   The lock and the steps are the release plugin's `cli_swap`, which server updates and
//!   rollbacks use too, so both follow the same rules.
//!
//! A system install publishes before either host firewall step (saving the policy or, with
//! `--host-firewall-off`, clearing the server role) and before any unit ([`publish_before`]), so
//! no unit, and no step after, ever names a copy that isn't there. Only an exact, absolute,
//! root-owned link to the copy is left alone; a relative link, or one another account owns, is
//! replaced when it points at one of our releases and refused otherwise.
//!
//! `uninstall --server` takes the command away again ([`plan_removal`], [`remove`], #1064) once
//! init's record says init published it: the copy and `infraternal.previous` only while each is
//! still a regular file root alone can change (a copy a later server update published belongs to
//! the same install), the link only while it still names the copy exactly (D395), and the
//! copy's folder only when nothing else is left in it.

use super::InstallError;
use crate::up::pinned::{self, Folder};
use infraternal_plugin_release::cli_link::{
    self, ACTIVE_NAME, CliPaths, PublishOutcome, SYSTEM_PATH_LINK,
};
pub(crate) use infraternal_plugin_release::cli_swap::Steps;
use infraternal_plugin_release::cli_swap::{self, Failure, Held, Link, Target};
use nix::fcntl::{OFlag, readlinkat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fstat};
use std::fs::File;
use std::io;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

/// The folder holding the copy, relative to the root it is published under.
const LIB: &str = "usr/local/lib/infraternal";
/// The folder holding the link on `PATH`, relative to the same root.
const BIN: &str = "usr/local/bin";
/// The link's name in [`BIN`].
const LINK_NAME: &str = "infraternal";

/// Where the system command is published: `/` and root in production
/// ([`Layout::system`]), a scratch folder and the test account in tests.
///
/// The link always names the absolute production copy (`/usr/local/lib/infraternal/infraternal`),
/// whatever the root, because that is the path the kernel and `up` read it as.
pub(crate) struct Layout<'a> {
    /// The folder standing in for `/`.
    pub(crate) root: &'a Path,
    /// The account every folder and file must belong to: root (0) in production.
    pub(crate) owner: u32,
}

impl Layout<'static> {
    /// The real system: `/`, owned by root.
    pub(crate) fn system() -> Self {
        Self {
            root: Path::new("/"),
            owner: 0,
        }
    }
}

/// The absolute path of the copy, which the link names and every sentence uses.
fn active_path() -> PathBuf {
    CliPaths::system().active()
}

/// Why the system command can't be published, each named so the sentence can say it.
#[derive(Debug)]
enum Conflict {
    /// A folder on the way is a link, not a folder, another account's, or writable by group or
    /// others.
    Folder(PathBuf),
    /// The copy already there is not a regular file root alone can change; the text says how.
    Image(String),
    /// `/usr/local/bin/infraternal` isn't ours; the text says what it is.
    Link(String),
    /// A step failed; the text says which and why.
    Failed(String),
    /// A step failed and putting back what it changed failed too; the text says both.
    Unrestored(String),
}

impl Conflict {
    /// The conflict for an error from a walk: the folder it names, or the failure.
    fn from_walk(error: &io::Error, what: &str) -> Self {
        match pinned::untrusted_path(error) {
            Some(path) => Self::Folder(path.to_owned()),
            None => Self::Failed(format!("could not {what}: {error}")),
        }
    }

    /// The sentence for this conflict. `when` ends it: what the install had not changed yet.
    fn sentence(&self, when: &str) -> String {
        let active = active_path();
        let why = match self {
            Self::Folder(path) => format!(
                "{} is a link, or an account other than root can change it, and the `infraternal` \
                 command that root runs would be published below it",
                path.display()
            ),
            Self::Image(why) | Self::Link(why) => why.clone(),
            Self::Failed(why) | Self::Unrestored(why) => format!(
                "the `infraternal` command could not be published at {}: {why}",
                active.display()
            ),
        };
        format!("{why}; server init stopped {when}.")
    }
}

/// The state of the link in `bin`, held open, or the conflict that refuses it.
fn link_state(bin: &Folder, owner: u32) -> Result<Link, Conflict> {
    let shown = SYSTEM_PATH_LINK;
    let Some(stat) = pinned::stat_at(bin, LINK_NAME)
        .map_err(|error| Conflict::Failed(format!("could not inspect {shown}: {error}")))?
    else {
        return Ok(Link::Missing);
    };
    if !pinned::is(&stat, libc::S_IFLNK) {
        return Err(Conflict::Link(format!(
            "{shown} is already there and is not a link, so it is not the `infraternal` command \
             server init manages"
        )));
    }
    let target =
        PathBuf::from(readlinkat(&bin.fd, LINK_NAME).map_err(|error| {
            Conflict::Failed(format!("could not read the link {shown}: {error}"))
        })?);
    // The raw bytes, never `Path` equality, which skips a trailing slash and `.` components:
    // a link to `…/infraternal/` names the copy but can't be run, so it is replaced.
    if target.as_os_str() == active_path().as_os_str() && stat.st_uid == owner {
        return Ok(Link::Current);
    }
    if cli_link::is_release_target(Path::new(shown), &target, &CliPaths::system()) {
        return Ok(Link::Ours);
    }
    Err(Conflict::Link(format!(
        "{shown} is a link to {}, which is not an infraternal release, so it is not the \
         `infraternal` command server init manages",
        target.display()
    )))
}

/// The copy already in `lib`, held open, when there is one root alone can change; the
/// conflict when it is anything else. It is checked as found, never changed to pass.
fn image_state(lib: &Folder, owner: u32) -> Result<Option<FileStat>, Conflict> {
    let active = active_path();
    let Some(stat) = pinned::stat_at(lib, ACTIVE_NAME).map_err(|error| {
        Conflict::Failed(format!("could not inspect {}: {error}", active.display()))
    })?
    else {
        return Ok(None);
    };
    let how = if !pinned::is(&stat, libc::S_IFREG) {
        "is not a regular file"
    } else if stat.st_uid != owner {
        "belongs to an account other than root"
    } else if stat.st_mode & 0o022 != 0 {
        "can be changed by group or others"
    } else {
        return Ok(Some(stat));
    };
    Err(Conflict::Image(format!(
        "{} is already there but {how}, so it can't be the copy root runs",
        active.display()
    )))
}

/// Refuse, before the install changes anything, when the system command can't be published
/// under `layout`: an untrusted folder on either tree, a copy root alone can't change, or a
/// `PATH` entry that isn't ours. Folders that aren't there yet are fine; [`publish`] makes them.
///
/// # Errors
/// [`InstallError::Hardened`] naming the conflict and saying nothing was changed.
pub(crate) fn preflight(layout: &Layout<'_>) -> Result<(), InstallError> {
    check(layout)
        .map_err(|conflict| InstallError::Hardened(conflict.sentence("before changing anything")))
}

/// [`preflight`]'s checks, returning the bare conflict. Nothing is made or changed.
fn check(layout: &Layout<'_>) -> Result<(), Conflict> {
    let root = pinned::open_root(layout.root, layout.owner)
        .map_err(|error| Conflict::from_walk(&error, "open /"))?;
    if let Some(lib) = pinned::walk(&root, LIB, layout.owner)
        .map_err(|error| Conflict::from_walk(&error, "open /usr/local/lib/infraternal"))?
    {
        image_state(&lib, layout.owner)?;
    }
    if let Some(bin) = pinned::walk(&root, BIN, layout.owner)
        .map_err(|error| Conflict::from_walk(&error, "open /usr/local/bin"))?
    {
        link_state(&bin, layout.owner)?;
    }
    Ok(())
}

/// The real steps of a system publish ([`Steps`], shared with server updates): the `SELinux`
/// labeller a server update uses, so the command works on an enforcing host, its read-only
/// check, and a plain `fsync` of the folder after each step. Tests pass their own [`Steps`]:
/// no label, and a sync that fails at one `cli_swap::Point`.
pub(crate) fn system_steps() -> Steps<'static> {
    Steps::new(
        &infraternal_agent::exec_label::executable_label,
        &infraternal_agent::exec_label::has_executable_label,
    )
}

/// A folder this publish holds, as the shared publish takes it.
fn held(folder: &Folder) -> Held<'_> {
    Held {
        fd: folder.fd.as_fd(),
        path: &folder.path,
    }
}

/// Publish `binary` as the system command's copy under `layout` and point the `PATH` link at
/// it, or fail with everything it replaced put back.
///
/// Production passes the binary `command_source` picks (the running binary, or the seeded
/// release the server runs, #1065), [`Layout::system`] and
/// [`system_steps`]; tests pass a scratch layout and may pass a sync that fails. See the
/// module docs for the checks and the order of the steps. When putting things back fails too,
/// the sentence says so and names what could not be put back.
///
/// # Errors
/// [`InstallError::Hardened`] naming the conflict or the failed step and saying the host
/// firewall and the units were not changed.
pub(crate) fn publish(
    binary: &Path,
    layout: &Layout<'_>,
    steps: &Steps<'_>,
) -> Result<PublishOutcome, InstallError> {
    publish_steps(binary, layout, steps).map_err(|conflict| {
        let when = if matches!(conflict, Conflict::Unrestored(_)) {
            "before changing the host firewall or any unit"
        } else {
            "before changing the host firewall or any unit, and left the command as it was"
        };
        InstallError::Hardened(conflict.sentence(when))
    })
}

/// [`publish`]'s steps, returning the bare conflict.
fn publish_steps(
    binary: &Path,
    layout: &Layout<'_>,
    steps: &Steps<'_>,
) -> Result<PublishOutcome, Conflict> {
    // The read-only checks first, so a refusal makes no folder; then the same checks again on
    // the folders this publish holds and writes through.
    check(layout)?;
    let owner = layout.owner;
    let root = pinned::open_root(layout.root, owner)
        .map_err(|error| Conflict::from_walk(&error, "open /"))?;
    let lib = pinned::walk_making(&root, LIB, owner)
        .map_err(|error| Conflict::from_walk(&error, "make /usr/local/lib/infraternal"))?;
    let bin = pinned::walk_making(&root, BIN, owner)
        .map_err(|error| Conflict::from_walk(&error, "make /usr/local/bin"))?;
    // One publisher at a time, server updates included: the shared lock on the copy's folder
    // itself, taken before anything is read and released when this returns. A second publish
    // waits here, so it never undoes or replaces a change the first one made.
    let _lock = cli_swap::lock(held(&lib)).map_err(|error| {
        Conflict::Failed(format!(
            "could not lock /usr/local/lib/infraternal for this publish: {error}"
        ))
    })?;
    let existing = image_state(&lib, owner)?;
    let link = link_state(&bin, owner)?;
    let failed = |step: &str, error: &dyn std::fmt::Display| {
        Conflict::Failed(format!("could not {step}: {error}"))
    };
    let source = open_source(binary).map_err(|error| {
        failed(
            &format!("open the program to publish, {}", binary.display()),
            &error,
        )
    })?;
    let current = existing
        .map(|stat| open_image(&lib, stat))
        .transpose()
        .map_err(|error| failed("open the copy", &error))?;
    let active = active_path();
    let target = Target {
        lib: held(&lib),
        bin: held(&bin),
        link_name: std::ffi::OsStr::new(LINK_NAME),
        link_to: &active,
    };
    cli_swap::publish(&source, &target, current.as_ref(), link, steps).map_err(|failure| {
        match failure {
            Failure::Label(_) | Failure::Failed(_) => Conflict::Failed(failure.to_string()),
            Failure::Unrestored(why) => Conflict::Unrestored(why),
        }
    })
}

/// Open the program to publish (the running binary, or a seeded release) to copy it: a
/// regular file, the final name never followed.
fn open_source(binary: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(binary)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            binary.display()
        )));
    }
    Ok(file)
}

/// Open the copy in `lib` that was checked as `stat`, and fail when it is no longer that file.
fn open_image(lib: &Folder, stat: FileStat) -> io::Result<File> {
    let fd = nix::fcntl::openat(
        &lib.fd,
        ACTIVE_NAME,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    let now = fstat(&fd)?;
    if (now.st_dev, now.st_ino) != (stat.st_dev, stat.st_ino) {
        return Err(io::Error::other("the copy changed while it was checked"));
    }
    Ok(File::from(fd))
}

/// Publish `binary` as the system command for real ([`publish`] with [`Layout::system`]), then
/// run `then`: the host firewall step and everything after it. A refused or failed publish
/// returns before `then` runs (#1062, #1063).
///
/// `binary` is the running binary, or on a seeded server the release it runs (#1065, chosen
/// by `command_source` in `install.rs`).
///
/// Returns what the publish did, beside `then`'s value.
///
/// # Errors
/// The publish's refusal, or `then`'s own error.
pub(crate) fn publish_system_before<T>(
    binary: &Path,
    then: impl FnOnce() -> Result<T, InstallError>,
) -> Result<(PublishOutcome, T), InstallError> {
    publish_before(binary, &Layout::system(), &system_steps(), then)
}

/// Publish `binary` under `layout` with `steps`, then run `then`; a refused or failed publish
/// returns before `then` runs. [`publish_system_before`] is the production call; tests pass
/// scratch layouts and steps. Returns what the publish did, beside `then`'s value: a copy
/// that was replaced means a running server's program changed on disk (#1065).
///
/// # Errors
/// The publish's refusal, or `then`'s own error.
pub(crate) fn publish_before<T>(
    binary: &Path,
    layout: &Layout<'_>,
    steps: &Steps<'_>,
    then: impl FnOnce() -> Result<T, InstallError>,
) -> Result<(PublishOutcome, T), InstallError> {
    let outcome = publish(binary, layout, steps)?;
    Ok((outcome, then()?))
}

/// The one sentence a finished system install prints about its command: the publish already
/// happened before the firewall step, so this only says where the command is. It names no
/// source: on a seeded server the copy comes from root's release, not the running binary
/// (#1065).
pub(crate) fn report() -> String {
    format!(
        "{SYSTEM_PATH_LINK} links to {}, the copy of the server's program that root runs.",
        active_path().display()
    )
}

/// The dry-run line: where the copy of `binary` would go and what would link to it, whatever
/// is on `PATH` today. A real run first checks both (see [`preflight`]) and stops on a conflict.
pub(crate) fn plan(binary: &Path) -> String {
    format!(
        "Would link {SYSTEM_PATH_LINK} to {}, a copy of {}, stopping before any change if a \
         folder on the way or the copy is not root's alone, or the link there is not one of \
         ours\n",
        active_path().display(),
        binary.display()
    )
}

/// What `uninstall --server` found of the system command, before it changes anything (#1064).
///
/// The folders are held open from the walk that checked them, and each copy is named by the
/// inode it had then, so [`remove`] never takes away a file put there after the check.
pub(crate) struct Removal {
    /// The folder holding the copy, when it exists.
    lib: Option<Folder>,
    /// The folder holding the link on `PATH`, when it exists.
    bin: Option<Folder>,
    /// The copies to remove, [`ACTIVE_NAME`] and `infraternal.previous`, each with the device
    /// and inode it was checked as.
    images: Vec<(&'static str, libc::dev_t, libc::ino_t)>,
    /// Whether `/usr/local/bin/infraternal` is a link to exactly the copy.
    link: bool,
    /// One sentence for each thing found that stays, and why.
    pub(crate) kept: Vec<String>,
}

impl Removal {
    /// One line per thing [`remove`] would take away, for the dry run and the review.
    pub(crate) fn planned(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.link {
            lines.push(format!("the link {SYSTEM_PATH_LINK}"));
        }
        for (name, ..) in &self.images {
            lines.push(CliPaths::system().lib_dir.join(name).display().to_string());
        }
        if self.lib.is_some() {
            lines.push(format!(
                "{}, if nothing else is left in it",
                CliPaths::system().lib_dir.display()
            ));
        }
        lines
    }
}

/// Look at the system command under `layout` for `uninstall --server`, changing nothing
/// (#1064). A copy is removed only while it is a regular file root alone can change, and the
/// link only while it names the copy exactly; anything else is kept and named in
/// [`Removal::kept`].
///
/// # Errors
/// [`InstallError::Hardened`] when a folder on the way is a link, another account's, or
/// writable by group or others: removing through it could take away someone else's file, so
/// uninstall stops before changing anything.
pub(crate) fn plan_removal(layout: &Layout<'_>) -> Result<Removal, InstallError> {
    let stop = |what: &str, error: &io::Error| {
        InstallError::Hardened(match pinned::untrusted_path(error) {
            Some(path) => format!(
                "{} is a link, or an account other than root can change it, so server \
                 uninstall won't remove the `infraternal` command through it; nothing was \
                 changed.",
                path.display()
            ),
            None => format!(
                "could not {what}: {error}; uninstall --server stopped before changing anything."
            ),
        })
    };
    let root =
        pinned::open_root(layout.root, layout.owner).map_err(|error| stop("open /", &error))?;
    let lib = pinned::walk(&root, LIB, layout.owner)
        .map_err(|error| stop("open /usr/local/lib/infraternal", &error))?;
    let bin = pinned::walk(&root, BIN, layout.owner)
        .map_err(|error| stop("open /usr/local/bin", &error))?;
    let failed = |what: &str, error: &io::Error| stop(&format!("inspect {what}"), error);
    let mut images = Vec::new();
    let mut kept = Vec::new();
    if let Some(lib) = &lib {
        for name in [ACTIVE_NAME, cli_link::PREVIOUS_NAME] {
            let shown = CliPaths::system().lib_dir.join(name);
            let Some(stat) = pinned::stat_at(lib, name)
                .map_err(|error| failed(&shown.display().to_string(), &error))?
            else {
                continue;
            };
            if pinned::is(&stat, libc::S_IFREG)
                && stat.st_uid == layout.owner
                && stat.st_mode & 0o022 == 0
            {
                images.push((name, stat.st_dev, stat.st_ino));
            } else {
                kept.push(format!(
                    "{} stays: it is not a file only root can change, so it isn't the copy \
                     server init made",
                    shown.display()
                ));
            }
        }
    }
    let mut link = false;
    if let Some(bin) = &bin
        && let Some(stat) =
            pinned::stat_at(bin, LINK_NAME).map_err(|error| failed(SYSTEM_PATH_LINK, &error))?
    {
        let exact = pinned::is(&stat, libc::S_IFLNK)
            && readlinkat(&bin.fd, LINK_NAME)
                .is_ok_and(|target| target.as_os_str() == active_path().as_os_str());
        if exact {
            link = true;
        } else {
            kept.push(format!(
                "{SYSTEM_PATH_LINK} stays: it is not a link to {}, so it isn't the command \
                 server init made",
                active_path().display()
            ));
        }
    }
    Ok(Removal {
        lib,
        bin,
        images,
        link,
        kept,
    })
}

/// Take away what [`plan_removal`] found under `layout`: the link while it still names the copy
/// exactly (D395), checked again and removed through the held folder, each copy while it is
/// still the inode that was checked, then the copy's folder when it is empty. A link already
/// gone is left gone, never reported as changed. Returns one line per thing removed, and adds to
/// `removal.kept` what changed since the check and so stays.
///
/// # Errors
/// A removal failed; the text names it. What was removed before it stays removed, and a rerun
/// finishes the rest.
pub(crate) fn remove(
    layout: &Layout<'_>,
    removal: &mut Removal,
) -> Result<Vec<String>, InstallError> {
    let failed = |what: String, error: &dyn std::fmt::Display| {
        InstallError::Hardened(format!(
            "could not remove {what}: {error}; uninstall --server stopped, and running it again \
             finishes the rest."
        ))
    };
    let mut removed = Vec::new();
    if removal.link
        && let Some(bin) = &removal.bin
    {
        // Checked again through the held folder, never by path: still a link, still naming
        // the copy exactly (D395). A link already gone is gone, not changed.
        let now = pinned::stat_at(bin, LINK_NAME)
            .map_err(|error| failed(SYSTEM_PATH_LINK.to_owned(), &error))?;
        match now {
            None => {}
            Some(stat)
                if pinned::is(&stat, libc::S_IFLNK)
                    && readlinkat(&bin.fd, LINK_NAME)
                        .is_ok_and(|target| target.as_os_str() == active_path().as_os_str()) =>
            {
                rustix::fs::unlinkat(&bin.fd, LINK_NAME, rustix::fs::AtFlags::empty())
                    .map_err(|error| failed(SYSTEM_PATH_LINK.to_owned(), &error))?;
                rustix::fs::fsync(&bin.fd)
                    .map_err(|error| failed(SYSTEM_PATH_LINK.to_owned(), &error))?;
                removed.push(format!("the link {SYSTEM_PATH_LINK}"));
            }
            Some(_) => removal.kept.push(format!(
                "{SYSTEM_PATH_LINK} stays: it changed after it was checked"
            )),
        }
    }
    let Some(lib) = &removal.lib else {
        return Ok(removed);
    };
    for &(name, device, inode) in &removal.images {
        let shown = CliPaths::system().lib_dir.join(name).display().to_string();
        let now = pinned::stat_at(lib, name).map_err(|error| failed(shown.clone(), &error))?;
        let same = now.is_some_and(|stat| (stat.st_dev, stat.st_ino) == (device, inode));
        if !same {
            removal
                .kept
                .push(format!("{shown} stays: it changed after it was checked"));
            continue;
        }
        rustix::fs::unlinkat(&lib.fd, name, rustix::fs::AtFlags::empty())
            .map_err(|error| failed(shown.clone(), &error))?;
        removed.push(shown);
    }
    rustix::fs::fsync(&lib.fd).map_err(|error| failed(lib.path.display().to_string(), &error))?;
    let shown = CliPaths::system().lib_dir.display().to_string();
    let root = pinned::open_root(layout.root, layout.owner)
        .map_err(|error| failed(shown.clone(), &error))?;
    let Some(parent) = pinned::walk(&root, "usr/local/lib", layout.owner)
        .map_err(|error| failed(shown.clone(), &error))?
    else {
        return Ok(removed);
    };
    let held = fstat(&lib.fd).map_err(|error| failed(shown.clone(), &error))?;
    let here =
        pinned::stat_at(&parent, "infraternal").map_err(|error| failed(shown.clone(), &error))?;
    if here.is_none_or(|stat| (stat.st_dev, stat.st_ino) != (held.st_dev, held.st_ino)) {
        return Ok(removed);
    }
    match rustix::fs::unlinkat(&parent.fd, "infraternal", rustix::fs::AtFlags::REMOVEDIR) {
        Ok(()) => {
            rustix::fs::fsync(&parent.fd).map_err(|error| failed(shown.clone(), &error))?;
            removed.push(shown);
        }
        Err(rustix::io::Errno::NOTEMPTY | rustix::io::Errno::EXIST) => removal
            .kept
            .push(format!("{shown} stays: other files are still in it")),
        Err(error) => return Err(failed(shown, &error)),
    }
    Ok(removed)
}

/// Init's publish against scratch layouts: kept, replaced and refused images, untrusted
/// folders, links, a late failure put back, and the order before the firewall.
#[cfg(test)]
#[path = "install_cli_tests.rs"]
mod tests;
