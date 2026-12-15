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
//!
//! A system install publishes before either host firewall step (saving the policy or, with
//! `--host-firewall-off`, clearing the server role) and before any unit ([`publish_before`]), so
//! no unit, and no step after, ever names a copy that isn't there. Only an exact, absolute,
//! root-owned link to the copy is left alone; a relative link, or one another account owns, is
//! replaced when it points at one of our releases and refused otherwise.
//!
//! Nothing here is journaled: `server uninstall` does not exist on dev yet, and removing the copy
//! and the link with it is follow-up work (#1064).

use super::InstallError;
use crate::up::pinned::{self, Folder};
use infraternal_plugin_release::cli_link::{
    self, ACTIVE_NAME, CliPaths, PREVIOUS_NAME, PublishOutcome, SYSTEM_PATH_LINK,
};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, readlinkat, renameat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fchmod, fstat};
use nix::unistd::{UnlinkatFlags, fsync, linkat, symlinkat, unlinkat};
use std::fs::File;
use std::io;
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
                "{} is a link, or an account other than root can change it, and server init \
                 would put the `infraternal` command that root runs at {} below it",
                path.display(),
                active.display()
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

/// What is at `/usr/local/bin/infraternal`, when it may stay or be replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkState {
    /// Nothing; the link is made.
    Missing,
    /// The exact absolute link to the copy, owned by root: left as it is.
    Current,
    /// A link to one of our releases (relative, another account's, or to an unpacked release):
    /// replaced.
    Ours,
}

/// The state of the link in `bin`, held open, or the conflict that refuses it.
fn link_state(bin: &Folder, owner: u32) -> Result<LinkState, Conflict> {
    let shown = SYSTEM_PATH_LINK;
    let Some(stat) = pinned::stat_at(bin, LINK_NAME)
        .map_err(|error| Conflict::Failed(format!("could not inspect {shown}: {error}")))?
    else {
        return Ok(LinkState::Missing);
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
        return Ok(LinkState::Current);
    }
    if cli_link::is_release_target(Path::new(shown), &target, &CliPaths::system()) {
        return Ok(LinkState::Ours);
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

/// The publish's changes the tests can reach: the labeller and the folder syncs.
///
/// Production uses [`Steps::system`]: the `SELinux` labeller a server update uses (so the
/// command works on an enforcing host) and a plain `fsync` of the folder after each step.
/// Tests label nothing and make one sync fail, to see a late failure put everything back.
pub(crate) struct Steps<'a> {
    /// Gives a staged copy the executable label.
    pub(crate) label: &'a dyn Fn(&File) -> io::Result<()>,
    /// Whether a copy already carries that label; nothing is written.
    pub(crate) labelled: &'a dyn Fn(&File) -> io::Result<bool>,
    /// Makes one step in a folder durable; called once after each rename, at `Point`.
    pub(crate) sync: &'a dyn Fn(&Folder, Point) -> io::Result<()>,
}

impl Steps<'static> {
    /// The real steps: the executable label and [`sync_folder`].
    pub(crate) fn system() -> Self {
        Self {
            label: &infraternal_agent::exec_label::executable_label,
            labelled: &infraternal_agent::exec_label::has_executable_label,
            sync: &sync_folder,
        }
    }
}

/// Where a publish makes a step durable, so a test can fail exactly there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    /// The copy's folder, once the earlier `infraternal.previous` also has its kept name. The
    /// production sync does nothing here: the sync at [`Point::Previous`] covers it.
    Kept,
    /// The copy's folder, once the old copy also has the name `infraternal.previous` (or, when
    /// it only stands aside, its temporary second name).
    Previous,
    /// The copy's folder, once the new copy is renamed over `infraternal`.
    Active,
    /// The link's folder, once the new link is renamed over `infraternal`.
    Link,
}

/// Sync `folder` so the rename just made in it survives a crash; the production
/// [`Steps::sync`].
///
/// # Errors
/// The sync failed; the publish then puts back what it changed.
pub(crate) fn sync_folder(folder: &Folder, at: Point) -> io::Result<()> {
    if at == Point::Kept {
        return Ok(());
    }
    fsync(&folder.fd).map_err(io::Error::from)
}

/// Publish `binary` as the system command's copy under `layout` and point the `PATH` link at
/// it, or fail with everything it replaced put back.
///
/// Production passes the running binary (`service_program`), [`Layout::system`] and
/// [`Steps::system`]; tests pass a scratch layout and may pass a sync that fails. See the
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
    // One publisher at a time: an exclusive lock on the copy's folder itself, held through the
    // descriptor this publish walks with and released when it closes. A second init waits here,
    // before it reads anything, so it never undoes or replaces a change the first one made.
    rustix::fs::flock(&lib.fd, rustix::fs::FlockOperation::LockExclusive).map_err(|error| {
        Conflict::Failed(format!(
            "could not lock /usr/local/lib/infraternal for this publish: {error}"
        ))
    })?;
    let existing = image_state(&lib, owner)?;
    let link = link_state(&bin, owner)?;
    let failed = |step: &str, error: &dyn std::fmt::Display| {
        Conflict::Failed(format!("could not {step}: {error}"))
    };

    let source = open_source(binary).map_err(|error| failed("open the running binary", &error))?;
    let wanted = infraternal_plugin_release::apply::digest(&source)
        .map_err(|error| failed("read the running binary", &error))?;
    let mut link_swap = LinkSwap::new(&bin, link);
    let mut old = if existing.is_some() {
        Old::Previous
    } else {
        Old::Missing
    };
    if let Some(stat) = existing {
        let current = open_image(&lib, stat).map_err(|error| failed("open the copy", &error))?;
        if infraternal_plugin_release::apply::digest(&current).ok() == Some(wanted) {
            // The same bytes. A copy that already is `0755` and labelled stays exactly as it is,
            // `.previous` too. Any other copy is never changed in place, where a failure later
            // could not undo it: a fresh copy replaces it through the same reversible swap,
            // and the old one only stands aside until the publish is done.
            let labelled = (steps.labelled)(&current)
                .map_err(|error| failed("read the copy's label", &error))?;
            if stat.st_mode & 0o7777 == 0o755 && labelled {
                if let Err(error) = link_swap.place(steps) {
                    return Err(undone("link the command", &error, &link_swap.undo()));
                }
                link_swap.finish();
                return Ok(PublishOutcome::Unchanged);
            }
            old = Old::Aside;
        }
    }

    let staged = Staged::new(&lib);
    stage(&source, &lib, &staged.name, steps.label).map_err(|error| {
        staged.discard();
        failed("copy the running binary", &error)
    })?;
    let mut swap = Swap::new(&lib, old);
    let replaced = swap
        .replace(&staged.name, steps)
        .and_then(|()| link_swap.place(steps));
    match replaced {
        Ok(()) => {
            swap.finish();
            link_swap.finish();
            Ok(match old {
                Old::Aside => PublishOutcome::Unchanged,
                Old::Missing | Old::Previous => PublishOutcome::Updated {
                    previous_saved: old == Old::Previous,
                },
            })
        }
        Err(error) => {
            staged.discard();
            let mut left = link_swap.undo();
            left.extend(swap.undo());
            Err(undone("publish the copy and its link", &error, &left))
        }
    }
}

/// The conflict for a `step` that failed with `error` after something was changed and put
/// back; `left` names each change that could not be put back.
fn undone(step: &str, error: &io::Error, left: &[String]) -> Conflict {
    if left.is_empty() {
        Conflict::Failed(format!("could not {step}: {error}"))
    } else {
        Conflict::Unrestored(format!(
            "could not {step}: {error}, and putting back what was there failed too: {}",
            left.join("; ")
        ))
    }
}

/// Open the running binary to copy it: a regular file, the final name never followed.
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

/// A unique name in a folder for one step's temporary file, so a crash leaves nothing that
/// stops the next run.
fn temporary(kind: &str) -> String {
    format!(".infraternal.{kind}-{}", uuid::Uuid::new_v4().simple())
}

/// The staged new copy's name in the copy's folder, removed again unless it was renamed into
/// place.
struct Staged<'a> {
    /// The folder, held open.
    lib: &'a Folder,
    /// The staged file's name in it.
    name: String,
}

impl<'a> Staged<'a> {
    /// A fresh name in `lib`; nothing is made yet.
    fn new(lib: &'a Folder) -> Self {
        Self {
            lib,
            name: temporary("new"),
        }
    }

    /// Remove the staged file if it is still there.
    fn discard(&self) {
        let _ = unlinkat(&self.lib.fd, self.name.as_str(), UnlinkatFlags::NoRemoveDir);
    }
}

/// Write a `0755` copy of `source` as the new file `name` in `lib` (never over anything),
/// label it and sync it.
fn stage(
    source: &File,
    lib: &Folder,
    name: &str,
    label: &dyn Fn(&File) -> io::Result<()>,
) -> io::Result<()> {
    use std::io::Seek as _;
    let fd = nix::fcntl::openat(
        &lib.fd,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o700),
    )?;
    let mut output = File::from(fd);
    let mut input = source;
    input.seek(io::SeekFrom::Start(0))?;
    io::copy(&mut input, &mut output)?;
    fchmod(&output, Mode::from_bits_truncate(0o755))?;
    label(&output)?;
    output.sync_all()
}

/// Where the copy already in place goes while a new one replaces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Old {
    /// There is no copy yet.
    Missing,
    /// It becomes `infraternal.previous`, the copy a rollback goes back to.
    Previous,
    /// It has the same bytes as the new one, so it only stands aside under a temporary name
    /// until the publish is done, and `.previous` stays as it is.
    Aside,
}

/// The copy's folder while the new copy replaces the old one: what moved, so a later failure
/// can put it back.
struct Swap<'a> {
    /// The copy's folder, held open.
    lib: &'a Folder,
    /// Where the copy already in place goes.
    old: Old,
    /// The old copy's temporary name while it stands aside ([`Old::Aside`]).
    aside: Option<String>,
    /// The earlier `infraternal.previous`, kept under this name until the publish is done.
    kept_previous: Option<String>,
    /// Whether the old copy now sits at `infraternal.previous`.
    previous_moved: bool,
    /// Whether the new copy is at `infraternal`.
    replaced: bool,
}

impl<'a> Swap<'a> {
    /// Nothing moved yet.
    fn new(lib: &'a Folder, old: Old) -> Self {
        Self {
            lib,
            old,
            aside: None,
            kept_previous: None,
            previous_moved: false,
            replaced: false,
        }
    }

    /// Keep the earlier `.previous` aside, link the old copy as `.previous` (or, for
    /// [`Old::Aside`], only under a temporary second name), then rename the staged file
    /// `staged` over the copy, syncing the folder after each step. Each step is recorded as it
    /// succeeds.
    fn replace(&mut self, staged: &str, steps: &Steps<'_>) -> io::Result<()> {
        let fd = &self.lib.fd;
        if self.old == Old::Aside {
            let aside = temporary("old");
            linkat(fd, ACTIVE_NAME, fd, aside.as_str(), AtFlags::empty())?;
            self.aside = Some(aside);
            (steps.sync)(self.lib, Point::Previous)?;
        }
        if self.old == Old::Previous {
            if pinned::stat_at(self.lib, PREVIOUS_NAME)?.is_some() {
                let kept = temporary("kept");
                linkat(fd, PREVIOUS_NAME, fd, kept.as_str(), AtFlags::empty())?;
                self.kept_previous = Some(kept);
                (steps.sync)(self.lib, Point::Kept)?;
            }
            let previous = temporary("previous");
            linkat(fd, ACTIVE_NAME, fd, previous.as_str(), AtFlags::empty())?;
            if let Err(error) = renameat(fd, previous.as_str(), fd, PREVIOUS_NAME) {
                let _ = unlinkat(fd, previous.as_str(), UnlinkatFlags::NoRemoveDir);
                return Err(error.into());
            }
            self.previous_moved = true;
            (steps.sync)(self.lib, Point::Previous)?;
        }
        renameat(fd, staged, fd, ACTIVE_NAME)?;
        self.replaced = true;
        (steps.sync)(self.lib, Point::Active)
    }

    /// Put back what [`Swap::replace`] moved: the old copy (or no copy), then the earlier
    /// `.previous`. Every step is tried; each one that fails is named in the list returned.
    ///
    /// The earlier `.previous` goes back only once the old copy is back at `infraternal`:
    /// until then `.previous` is the old copy's only name, and renaming over it would lose it.
    fn undo(&self) -> Vec<String> {
        let fd = &self.lib.fd;
        let mut left = Vec::new();
        let mut copy_back = true;
        if let Some(aside) = &self.aside {
            // The old copy stood aside under a second name; it goes back over the new one,
            // or its second name goes if the new one never got there.
            let restored = if self.replaced {
                renameat(fd, aside.as_str(), fd, ACTIVE_NAME)
            } else {
                unlinkat(fd, aside.as_str(), UnlinkatFlags::NoRemoveDir)
            };
            if let Err(error) = restored {
                note(&mut left, "putting the old copy back", error);
            }
        } else if self.replaced && self.old == Old::Missing {
            if let Err(error) = unlinkat(fd, ACTIVE_NAME, UnlinkatFlags::NoRemoveDir) {
                note(&mut left, "removing the new copy", error);
            }
        } else if self.replaced {
            // `.previous` is the old copy's inode: renaming it back restores the copy exactly.
            if let Err(error) = renameat(fd, PREVIOUS_NAME, fd, ACTIVE_NAME) {
                note(
                    &mut left,
                    "putting the old copy back from infraternal.previous",
                    error,
                );
                copy_back = false;
            }
        } else if self.previous_moved {
            // The copy was never replaced; `.previous` is only a second name for it.
            if let Err(error) = unlinkat(fd, PREVIOUS_NAME, UnlinkatFlags::NoRemoveDir) {
                note(
                    &mut left,
                    "removing the second name infraternal.previous",
                    error,
                );
            }
        }
        if let Some(kept) = &self.kept_previous {
            if !copy_back {
                left.push(format!(
                    "the earlier infraternal.previous is still at {}",
                    self.lib.path.join(kept).display()
                ));
            } else if !self.previous_moved {
                // `.previous` was never replaced, so the kept name is a second name for the
                // same file; renaming one name of a file over another does nothing, so it goes.
                if let Err(error) = unlinkat(fd, kept.as_str(), UnlinkatFlags::NoRemoveDir) {
                    note(
                        &mut left,
                        "removing the second name of infraternal.previous",
                        error,
                    );
                }
            } else if let Err(error) = renameat(fd, kept.as_str(), fd, PREVIOUS_NAME) {
                note(
                    &mut left,
                    "putting the earlier infraternal.previous back",
                    error,
                );
            }
        }
        if let Err(error) = fsync(fd) {
            note(&mut left, "syncing the copy's folder", error);
        }
        left
    }

    /// The publish is done: drop the earlier `.previous`, which the old copy replaced, or the
    /// old copy's second name when it only stood aside.
    fn finish(&self) {
        if let Some(aside) = &self.aside {
            let _ = unlinkat(&self.lib.fd, aside.as_str(), UnlinkatFlags::NoRemoveDir);
            let _ = fsync(&self.lib.fd);
        }
        if let Some(kept) = &self.kept_previous {
            let _ = unlinkat(&self.lib.fd, kept.as_str(), UnlinkatFlags::NoRemoveDir);
            let _ = fsync(&self.lib.fd);
        }
    }
}

/// Add one step that could not be put back, `what` and the `error` it failed with, to `left`.
fn note(left: &mut Vec<String>, what: &str, error: Errno) {
    left.push(format!("{what} ({error})"));
}

/// The `PATH` link while it is pointed at the copy: what was there, so a later failure can
/// put it back.
struct LinkSwap<'a> {
    /// The link's folder, held open.
    bin: &'a Folder,
    /// What was at the link's name before.
    found: LinkState,
    /// A second name for the old link, kept until the publish is done.
    kept: Option<String>,
    /// The new link's name before its rename, while it is still there.
    temporary: Option<String>,
    /// Whether the new link is at `infraternal`.
    placed: bool,
}

impl<'a> LinkSwap<'a> {
    /// Nothing changed yet; `found` is what [`link_state`] found.
    fn new(bin: &'a Folder, found: LinkState) -> Self {
        Self {
            bin,
            found,
            kept: None,
            temporary: None,
            placed: false,
        }
    }

    /// Point `/usr/local/bin/infraternal` at the absolute copy, unless it already is the
    /// exact link: keep a second name for the old link, make the new link beside it, rename
    /// it over the old name (so the name is always one or the other) and sync the folder.
    fn place(&mut self, steps: &Steps<'_>) -> io::Result<()> {
        let fd = &self.bin.fd;
        match self.found {
            LinkState::Current => return Ok(()),
            LinkState::Missing => {}
            LinkState::Ours => {
                // A hard link to the link itself: Linux never follows it without
                // `AT_SYMLINK_FOLLOW`.
                let kept = temporary("kept-link");
                linkat(fd, LINK_NAME, fd, kept.as_str(), AtFlags::empty())?;
                self.kept = Some(kept);
            }
        }
        let name = temporary("link");
        symlinkat(active_path().as_os_str(), fd, name.as_str())?;
        self.temporary = Some(name.clone());
        renameat(fd, name.as_str(), fd, LINK_NAME)?;
        self.temporary = None;
        self.placed = true;
        (steps.sync)(self.bin, Point::Link)
    }

    /// Put back what [`LinkSwap::place`] changed: the old link, or no link. Every step is
    /// tried; each one that fails is named in the list returned.
    fn undo(&self) -> Vec<String> {
        let fd = &self.bin.fd;
        let mut left = Vec::new();
        if let Some(name) = &self.temporary
            && let Err(error) = unlinkat(fd, name.as_str(), UnlinkatFlags::NoRemoveDir)
        {
            note(&mut left, "removing the new link", error);
        }
        match (&self.kept, self.placed) {
            (Some(kept), true) => {
                if let Err(error) = renameat(fd, kept.as_str(), fd, LINK_NAME) {
                    note(&mut left, "putting the old link back", error);
                }
            }
            (None, true) => {
                if let Err(error) = unlinkat(fd, LINK_NAME, UnlinkatFlags::NoRemoveDir) {
                    note(&mut left, "removing the new link", error);
                }
            }
            (Some(kept), false) => {
                // The old link was never replaced; `kept` is only a second name for it.
                if let Err(error) = unlinkat(fd, kept.as_str(), UnlinkatFlags::NoRemoveDir) {
                    note(&mut left, "removing a second name for the old link", error);
                }
            }
            (None, false) => {}
        }
        if let Err(error) = fsync(fd) {
            note(&mut left, "syncing the link's folder", error);
        }
        left
    }

    /// The publish is done: drop the second name for the old link.
    fn finish(&self) {
        if let Some(kept) = &self.kept {
            let _ = unlinkat(&self.bin.fd, kept.as_str(), UnlinkatFlags::NoRemoveDir);
            let _ = fsync(&self.bin.fd);
        }
    }
}

/// Publish the running binary as the system command for real ([`publish`] with
/// [`Layout::system`]), then run `then`: the host firewall step and everything after it.
/// A refused or failed publish returns before `then` runs (#1062, #1063).
///
/// # Errors
/// The publish's refusal, or `then`'s own error.
pub(crate) fn publish_system_before<T>(
    then: impl FnOnce() -> Result<T, InstallError>,
) -> Result<T, InstallError> {
    let binary = super::service_program().map_err(InstallError::Io)?;
    publish_before(&binary, &Layout::system(), &Steps::system(), then)
}

/// Publish `binary` under `layout` with `steps`, then run `then`; a refused or failed publish
/// returns before `then` runs. [`publish_system_before`] is the production call; tests pass
/// scratch layouts and steps.
///
/// # Errors
/// The publish's refusal, or `then`'s own error.
pub(crate) fn publish_before<T>(
    binary: &Path,
    layout: &Layout<'_>,
    steps: &Steps<'_>,
    then: impl FnOnce() -> Result<T, InstallError>,
) -> Result<T, InstallError> {
    publish(binary, layout, steps)?;
    then()
}

/// The one sentence a finished system install prints about its command: the publish already
/// happened before the firewall step, so this only says where the command is.
pub(crate) fn report(binary: &Path) -> String {
    format!(
        "{SYSTEM_PATH_LINK} links to {}, the copy of {} that root runs.",
        active_path().display(),
        binary.display()
    )
}

/// The dry-run line: where the copy of `binary` would go and what would link to it, whatever
/// is on `PATH` today. A real run first checks both (see [`preflight`]) and stops on a conflict.
pub(crate) fn plan(binary: &Path) -> String {
    format!(
        "Would link {SYSTEM_PATH_LINK} to {}, a copy of {}, stopping before any change if a \
         folder on the way, the copy or the link is not root's alone\n",
        active_path().display(),
        binary.display()
    )
}

/// Init's publish against scratch layouts: kept, replaced and refused images, untrusted
/// folders, links, a late failure put back, and the order before the firewall.
#[cfg(test)]
#[path = "install_cli_tests.rs"]
mod tests;
