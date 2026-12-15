//! The one way the world-executable CLI copy and its `PATH` link are replaced (#211, #1062).
//!
//! Two callers publish the same files, `/usr/local/lib/infraternal/infraternal` and the link
//! `/usr/local/bin/infraternal`: a system `server init` (`install::cli` in the `infraternal`
//! crate, which walks to both folders from `/` itself) and every server update or rollback
//! ([`crate::cli_link`]). Both hold the two folders open and hand them here, so every rule
//! below holds for both:
//!
//! - **One at a time.** [`lock`] takes an exclusive `flock` on the copy's folder itself. Each
//!   caller takes it before it reads what is there and keeps it until the publish is done, so
//!   one publish never undoes or replaces another's change.
//! - **Nothing trusted is changed in place.** A copy with the new bytes that already is `0755`
//!   and carries the executable label ([`Steps::labelled`]) is left exactly as it is. Any other
//!   copy, even one with the same bytes, is replaced by a fresh copy staged beside it (`O_EXCL`,
//!   `0755`, labelled, synced) and renamed over it, so a failure later can always put the old
//!   inode back as it was.
//! - **Every change can be put back.** The copy being replaced becomes `infraternal.previous`
//!   (or, when it has the same bytes, only stands aside under a temporary second name), the
//!   earlier `infraternal.previous` is kept under a second name until the end, and the link is
//!   made beside its final name and renamed into place. If any step fails, including a folder
//!   sync after a rename, every change is put back in reverse; a step that can't be put back is
//!   named in [`Failure::Unrestored`], and the old copy's only remaining name is never renamed
//!   over.
//!
//! All steps are relative to the held folders; no path is looked up again by name.

use crate::cli_link::{ACTIVE_NAME, PREVIOUS_NAME, PublishOutcome};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, Flock, FlockArg, OFlag, renameat};
use nix::sys::stat::{Mode, fchmod, fstatat};
use nix::unistd::{UnlinkatFlags, fsync, linkat, symlinkat, unlinkat};
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

/// A folder the caller holds open, and its path, used only in messages.
#[derive(Clone, Copy, Debug)]
pub struct Held<'a> {
    /// The open folder; every step is relative to it.
    pub fd: BorrowedFd<'a>,
    /// Where it is, for messages only.
    pub path: &'a Path,
}

/// The exclusive lock on the copy's folder, released when dropped.
#[derive(Debug)]
pub struct Lock {
    /// The lock, on a second descriptor of the same open folder; never read, only dropped.
    _held: Flock<OwnedFd>,
}

/// Take the exclusive publish lock on `lib`, the copy's folder, waiting while another publish
/// holds it. Take it before reading what is in either folder and keep it until the publish is
/// done.
///
/// # Errors
/// The folder can't be locked.
pub fn lock(lib: Held<'_>) -> io::Result<Lock> {
    let fd = lib.fd.try_clone_to_owned()?;
    Flock::lock(fd, FlockArg::LockExclusive)
        .map(|held| Lock { _held: held })
        .map_err(|(_, error)| io::Error::from(error))
}

/// What is at the link's name, as the caller judged it under the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// Nothing; the link is made.
    Missing,
    /// Already the exact link to the copy: left as it is.
    Current,
    /// A link to one of our releases that isn't the exact link: replaced.
    Ours,
}

/// The parts of a publish that differ between production and tests: the labeller, the label
/// check and the folder syncs.
pub struct Steps<'a> {
    /// Gives a staged copy the executable label.
    pub label: &'a dyn Fn(&File) -> io::Result<()>,
    /// Whether a copy already carries that label; nothing is written.
    pub labelled: &'a dyn Fn(&File) -> io::Result<bool>,
    /// Makes one step in a folder durable; called once after each step, at `Point`.
    pub sync: &'a dyn Fn(Held<'_>, Point) -> io::Result<()>,
}

impl<'a> Steps<'a> {
    /// Steps with `label` and `labelled` and the real folder sync ([`sync_folder`]).
    #[must_use]
    pub fn new(
        label: &'a dyn Fn(&File) -> io::Result<()>,
        labelled: &'a dyn Fn(&File) -> io::Result<bool>,
    ) -> Self {
        Self {
            label,
            labelled,
            sync: &sync_folder,
        }
    }
}

/// Where a publish makes a step durable, so a test can fail exactly there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    /// The copy's folder, once the earlier `infraternal.previous` also has its kept name. The
    /// production sync does nothing here: the sync at [`Point::Previous`] covers it.
    Kept,
    /// The copy's folder, once the old copy also has the name `infraternal.previous` (or, when
    /// it only stands aside, its temporary second name).
    Previous,
    /// The copy's folder, once the new copy is renamed over `infraternal`.
    Active,
    /// The link's folder, once the new link is renamed over its name.
    Link,
}

/// Sync `folder` so the step just made in it survives a crash; the production
/// [`Steps::sync`].
///
/// # Errors
/// The sync failed; the publish then puts back what it changed.
pub fn sync_folder(folder: Held<'_>, at: Point) -> io::Result<()> {
    if at == Point::Kept {
        return Ok(());
    }
    fsync(folder.fd).map_err(io::Error::from)
}

/// Why a publish failed. Each text is a plain clause that starts with "could not".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The staged copy could not be labelled; nothing visible was changed. Holds the
    /// labeller's error.
    Label(String),
    /// A step failed and everything it changed was put back.
    Failed(String),
    /// A step failed and putting back what it changed failed too; the text names both.
    Unrestored(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Label(why) => write!(f, "could not label the new copy: {why}"),
            Self::Failed(why) | Self::Unrestored(why) => f.write_str(why),
        }
    }
}

/// The two held folders a publish writes in, and what the link is called and names.
pub struct Target<'a> {
    /// The copy's folder: `infraternal`, `infraternal.previous` and staged files.
    pub lib: Held<'a>,
    /// The link's folder.
    pub bin: Held<'a>,
    /// The link's name in `bin`.
    pub link_name: &'a OsStr,
    /// What the link names: the copy's path, exactly as the link must hold it.
    pub link_to: &'a Path,
}

/// Publish `source` as the copy in `target.lib` and point the link at it, or fail with every
/// change put back. `existing` is the copy already there, opened by the caller under its own
/// checks (`None` when there is none); `link` is what the caller found at the link's name.
/// Call it holding [`lock`].
///
/// # Errors
/// A [`Failure`] naming the step that failed, and what couldn't be put back, if anything.
pub fn publish(
    source: &File,
    target: &Target<'_>,
    existing: Option<&File>,
    link: Link,
    steps: &Steps<'_>,
) -> Result<PublishOutcome, Failure> {
    let failed = |step: &str, error: &dyn fmt::Display| {
        Failure::Failed(format!("could not {step}: {error}"))
    };
    let wanted =
        crate::apply::digest(source).map_err(|error| failed("read the new image", &error))?;
    sweep_lib(target.lib);
    let mut link_swap = LinkSwap::new(target, link);
    let mut old = if existing.is_some() {
        Old::Previous
    } else {
        Old::Missing
    };
    if let Some(current) = existing
        && crate::apply::digest(current).ok() == Some(wanted)
    {
        // The same bytes. A copy that already is `0755` and labelled stays exactly as it is,
        // `.previous` too. Any other copy is never changed in place, where a failure later
        // could not undo it: a fresh copy replaces it through the same reversible swap, and
        // the old one only stands aside until the publish is done.
        let mode = current
            .metadata()
            .map_err(|error| failed("inspect the copy", &error))?
            .mode();
        let labelled =
            (steps.labelled)(current).map_err(|error| failed("read the copy's label", &error))?;
        if mode & 0o7777 == 0o755 && labelled {
            if let Err(error) = link_swap.place(steps) {
                return Err(undone("link the command", &error, &link_swap.undo()));
            }
            link_swap.finish();
            return Ok(PublishOutcome::Unchanged);
        }
        old = Old::Aside;
    }

    let staged = Staged::new(target.lib);
    stage(source, target.lib, &staged.name, steps.label).map_err(|error| {
        staged.discard();
        match error {
            Staging::Label(error) => Failure::Label(error.to_string()),
            Staging::Io(error) => failed("copy the new image", &error),
        }
    })?;
    let mut swap = Swap::new(target.lib, old);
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

/// The failure for a `step` that failed with `error` after something was changed and put
/// back; `left` names each change that could not be put back.
fn undone(step: &str, error: &io::Error, left: &[String]) -> Failure {
    if left.is_empty() {
        Failure::Failed(format!("could not {step}: {error}"))
    } else {
        Failure::Unrestored(format!(
            "could not {step}: {error}, and putting back what was there failed too: {}",
            left.join("; ")
        ))
    }
}

/// Prefixes of temporary files this module creates in `lib` and may sweep after a crash.
const LIB_TEMP_PREFIXES: [&str; 4] = [
    ".infraternal.new-",
    ".infraternal.old-",
    ".infraternal.kept-",
    ".infraternal.previous-",
];

/// Whether `name` is one of this module's own temporary file names in `lib`.
fn is_lib_temporary(name: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = name.as_bytes();
    LIB_TEMP_PREFIXES
        .iter()
        .any(|prefix| bytes.starts_with(prefix.as_bytes()) && bytes.len() > prefix.len())
}

/// Remove temporary files left in `lib` by a crashed publish, under [`lock`].
///
/// Only regular files whose name begins with one of [`LIB_TEMP_PREFIXES`] (followed by a
/// suffix) are unlinked, relative to `lib.fd` without re-walking any path. Directories,
/// symlinks, and every other entry are left untouched. Cleanup is best-effort so an entry that
/// cannot be removed never blocks a publish.
fn sweep_lib(lib: Held<'_>) {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(dir_fd) = nix::fcntl::openat(
        lib.fd,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let Ok(mut listing) = nix::dir::Dir::from_fd(dir_fd) else {
        return;
    };
    let mut stale = Vec::new();
    for entry in listing.iter().flatten() {
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if is_lib_temporary(name) {
            stale.push(name.to_owned());
        }
    }
    drop(listing);
    let mut removed = false;
    for name in &stale {
        let Ok(stat) = fstatat(lib.fd, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) else {
            continue;
        };
        if stat.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG {
            continue;
        }
        if unlinkat(lib.fd, name.as_os_str(), UnlinkatFlags::NoRemoveDir).is_ok() {
            removed = true;
        }
    }
    if removed {
        let _ = fsync(lib.fd);
    }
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
    lib: Held<'a>,
    /// The staged file's name in it.
    name: String,
}

impl<'a> Staged<'a> {
    /// A fresh name in `lib`; nothing is made yet.
    fn new(lib: Held<'a>) -> Self {
        Self {
            lib,
            name: temporary("new"),
        }
    }

    /// Remove the staged file if it is still there.
    fn discard(&self) {
        let _ = unlinkat(self.lib.fd, self.name.as_str(), UnlinkatFlags::NoRemoveDir);
    }
}

/// Why staging a copy failed: the labeller, or any other step.
enum Staging {
    /// [`Steps::label`] refused the staged copy.
    Label(io::Error),
    /// Making, writing or syncing the staged copy failed.
    Io(io::Error),
}

impl From<io::Error> for Staging {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Errno> for Staging {
    fn from(error: Errno) -> Self {
        Self::Io(error.into())
    }
}

/// Write a `0755` copy of `source` as the new file `name` in `lib` (never over anything),
/// label it and sync it. The copy stops at the largest image a release may hold.
fn stage(
    source: &File,
    lib: Held<'_>,
    name: &str,
    label: &dyn Fn(&File) -> io::Result<()>,
) -> Result<(), Staging> {
    use std::io::{Read as _, Seek as _};
    let fd = nix::fcntl::openat(
        lib.fd,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o700),
    )?;
    let mut output = File::from(fd);
    let mut input = source;
    input.seek(io::SeekFrom::Start(0))?;
    let limit = crate::update::MAX_IMAGE;
    let copied = io::copy(&mut input.take(limit.saturating_add(1)), &mut output)?;
    if copied > limit {
        return Err(Staging::Io(io::Error::other(
            "the image is larger than a release image may be",
        )));
    }
    fchmod(&output, Mode::from_bits_truncate(0o755))?;
    label(&output).map_err(Staging::Label)?;
    output.sync_all()?;
    Ok(())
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
    lib: Held<'a>,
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
    fn new(lib: Held<'a>, old: Old) -> Self {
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
        let fd = self.lib.fd;
        if self.old == Old::Aside {
            let aside = temporary("old");
            linkat(fd, ACTIVE_NAME, fd, aside.as_str(), AtFlags::empty())?;
            self.aside = Some(aside);
            (steps.sync)(self.lib, Point::Previous)?;
        }
        if self.old == Old::Previous {
            if present(self.lib, PREVIOUS_NAME)? {
                let kept = temporary("kept");
                linkat(fd, PREVIOUS_NAME, fd, kept.as_str(), AtFlags::empty())?;
                self.kept_previous = Some(kept);
                (steps.sync)(self.lib, Point::Kept)?;
            }
            let previous = temporary("previous");
            linkat(fd, ACTIVE_NAME, fd, previous.as_str(), AtFlags::empty())?;
            let moved = renameat(fd, previous.as_str(), fd, PREVIOUS_NAME);
            // When `.previous` already was a second name of the copy (a stop between the two
            // steps of an earlier publish), the rename does nothing and leaves the temporary
            // name; it goes either way.
            let _ = unlinkat(fd, previous.as_str(), UnlinkatFlags::NoRemoveDir);
            moved?;
            self.previous_moved = true;
            (steps.sync)(self.lib, Point::Previous)?;
        }
        renameat(fd, staged, fd, ACTIVE_NAME)?;
        self.replaced = true;
        (steps.sync)(self.lib, Point::Active)
    }

    /// Whether [`Swap::replace`] changed anything in `lib` that [`Swap::undo`] must put back
    /// and sync.
    fn lib_changed(&self) -> bool {
        self.aside.is_some() || self.kept_previous.is_some() || self.previous_moved || self.replaced
    }

    /// Put back what [`Swap::replace`] moved: the old copy (or no copy), then the earlier
    /// `.previous`. Every step is tried; each one that fails is named in the list returned.
    ///
    /// The earlier `.previous` goes back only once the old copy is back at `infraternal`:
    /// until then `.previous` is the old copy's only name, and renaming over it would lose it.
    fn undo(&self) -> Vec<String> {
        if !self.lib_changed() {
            return Vec::new();
        }
        let fd = self.lib.fd;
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
            } else {
                // A rename onto another name of the same file does nothing; the kept name
                // goes once the rename succeeded and `.previous` names that file again.
                let _ = unlinkat(fd, kept.as_str(), UnlinkatFlags::NoRemoveDir);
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
            let _ = unlinkat(self.lib.fd, aside.as_str(), UnlinkatFlags::NoRemoveDir);
            let _ = fsync(self.lib.fd);
        }
        if let Some(kept) = &self.kept_previous {
            let _ = unlinkat(self.lib.fd, kept.as_str(), UnlinkatFlags::NoRemoveDir);
            let _ = fsync(self.lib.fd);
        }
    }
}

/// Whether `name` exists in `folder`, never following a link.
fn present(folder: Held<'_>, name: &str) -> io::Result<bool> {
    match fstatat(folder.fd, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::ENOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Add one step that could not be put back, `what` and the `error` it failed with, to `left`.
fn note(left: &mut Vec<String>, what: &str, error: Errno) {
    left.push(format!("{what} ({error})"));
}

/// The link while it is pointed at the copy: what was there, so a later failure can put it
/// back.
struct LinkSwap<'a> {
    /// The link's folder, held open.
    bin: Held<'a>,
    /// The link's name in `bin`.
    name: &'a OsStr,
    /// What the link names.
    to: &'a Path,
    /// What was at the link's name before.
    found: Link,
    /// A second name for the old link, kept until the publish is done.
    kept: Option<String>,
    /// The new link's name before its rename, while it is still there.
    temporary: Option<String>,
    /// Whether the new link is at its name.
    placed: bool,
}

impl<'a> LinkSwap<'a> {
    /// Nothing changed yet; `found` is what the caller found at the link's name.
    fn new(target: &Target<'a>, found: Link) -> Self {
        Self {
            bin: target.bin,
            name: target.link_name,
            to: target.link_to,
            found,
            kept: None,
            temporary: None,
            placed: false,
        }
    }

    /// Point the link at the copy, unless it already is the exact link: keep a second name for
    /// the old link, make the new link beside it, rename it over the old name (so the name is
    /// always one or the other) and sync the folder.
    fn place(&mut self, steps: &Steps<'_>) -> io::Result<()> {
        let fd = self.bin.fd;
        match self.found {
            Link::Current => return Ok(()),
            Link::Missing => {}
            Link::Ours => {
                // A hard link to the link itself: it is never followed without
                // `AT_SYMLINK_FOLLOW`.
                let kept = temporary("kept-link");
                linkat(fd, self.name, fd, kept.as_str(), AtFlags::empty())?;
                self.kept = Some(kept);
            }
        }
        let name = temporary("link");
        symlinkat(self.to, fd, name.as_str())?;
        self.temporary = Some(name.clone());
        renameat(fd, name.as_str(), fd, self.name)?;
        self.temporary = None;
        self.placed = true;
        (steps.sync)(self.bin, Point::Link)
    }

    /// Whether [`LinkSwap::place`] changed anything in `bin` that [`LinkSwap::undo`] must put
    /// back and sync.
    fn bin_changed(&self) -> bool {
        self.kept.is_some() || self.temporary.is_some() || self.placed
    }

    /// Put back what [`LinkSwap::place`] changed: the old link, or no link. Every step is
    /// tried; each one that fails is named in the list returned.
    fn undo(&self) -> Vec<String> {
        if !self.bin_changed() {
            return Vec::new();
        }
        let fd = self.bin.fd;
        let mut left = Vec::new();
        if let Some(name) = &self.temporary
            && let Err(error) = unlinkat(fd, name.as_str(), UnlinkatFlags::NoRemoveDir)
        {
            note(&mut left, "removing the new link", error);
        }
        match (&self.kept, self.placed) {
            (Some(kept), true) => {
                if let Err(error) = renameat(fd, kept.as_str(), fd, self.name) {
                    note(&mut left, "putting the old link back", error);
                }
            }
            (None, true) => {
                if let Err(error) = unlinkat(fd, self.name, UnlinkatFlags::NoRemoveDir) {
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
            let _ = unlinkat(self.bin.fd, kept.as_str(), UnlinkatFlags::NoRemoveDir);
            let _ = fsync(self.bin.fd);
        }
    }
}

/// Unit tests for `cli_swap` undo and cleanup guarantees (#1077).
#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "unit tests unwrap fixture setup and assertions"
    )]
    use super::*;
    use std::io::Write as _;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    /// A `Swap` whose folder was never modified skips `fsync` in `undo`.
    #[test]
    fn swap_undo_skips_fsync_when_nothing_changed() {
        let (sock, _peer) = UnixStream::pair().unwrap();
        let lib = Held {
            fd: sock.as_fd(),
            path: Path::new("/untouched-lib"),
        };
        let swap = Swap::new(lib, Old::Missing);
        assert!(
            swap.undo().is_empty(),
            "undo tried to fsync an untouched lib folder"
        );
    }

    /// A `LinkSwap` whose folder was never modified skips `fsync` in `undo`.
    #[test]
    fn link_swap_undo_skips_fsync_when_nothing_changed() {
        let (sock, _peer) = UnixStream::pair().unwrap();
        let held = Held {
            fd: sock.as_fd(),
            path: Path::new("/untouched-bin"),
        };
        let target = Target {
            lib: held,
            bin: held,
            link_name: OsStr::new("infraternal"),
            link_to: Path::new("/usr/local/lib/infraternal/infraternal"),
        };
        let link_swap = LinkSwap::new(&target, Link::Missing);
        assert!(
            link_swap.undo().is_empty(),
            "undo tried to fsync an untouched bin folder"
        );
    }

    /// When `Swap::replace` fails before `LinkSwap::place` runs, `publish` returns
    /// `Failure::Failed` instead of `Failure::Unrestored` from syncing the untouched `bin` fd.
    #[test]
    fn publish_does_not_fsync_untouched_bin_folder_on_swap_failure() {
        let root = std::env::temp_dir().join(format!("cli-swap-{}", uuid::Uuid::new_v4().simple()));
        let lib_path = root.join("lib");
        std::fs::create_dir_all(&lib_path).unwrap();
        let source_path = root.join("image");
        let mut src = File::create(&source_path).unwrap();
        src.write_all(b"release-image").unwrap();
        let source = File::open(&source_path).unwrap();
        let lib_dir = File::open(&lib_path).unwrap();
        // A Unix socket fd rejects fsync with EINVAL, proving an untouched bin folder is never synced.
        let (bin_sock, _peer) = UnixStream::pair().unwrap();
        let target = Target {
            lib: Held {
                fd: lib_dir.as_fd(),
                path: &lib_path,
            },
            bin: Held {
                fd: bin_sock.as_fd(),
                path: Path::new("/untouched-bin"),
            },
            link_name: OsStr::new("infraternal"),
            link_to: &PathBuf::from("/usr/local/lib/infraternal/infraternal"),
        };
        let label = |_: &File| Ok(());
        let labelled = |_: &File| Ok(true);
        let fail_active = |folder: Held<'_>, at: Point| {
            if at == Point::Active {
                return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
            }
            sync_folder(folder, at)
        };
        let steps = Steps {
            label: &label,
            labelled: &labelled,
            sync: &fail_active,
        };

        let _lock = lock(target.lib).unwrap();
        let err = publish(&source, &target, None, Link::Missing, &steps).unwrap_err();
        assert!(
            matches!(err, Failure::Failed(_)),
            "expected Failure::Failed, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
