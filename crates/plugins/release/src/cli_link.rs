//! World-executable CLI copy and `/usr/local/bin/infraternal` link that follow server updates (#211).
//!
//! A self-updating root server runs from `<data>/updates/current/infraternal`, inside a `0700`
//! root-only data folder that non-root users cannot traverse. Putting `/usr/local/bin/infraternal`
//! on that boot pointer would break non-root CLI invocations (`infraternal --version`, skills,
//! remote commands), while leaving `/usr/local/bin/infraternal` pointed at a static `/opt` release
//! makes the command on `PATH` lag behind every `server update apply`.
//!
//! Whenever a server switch commits (after its health check passes), during `server update adopt`,
//! and on manual rollback, this module maintains a world-executable (`0755`, root-owned) copy of
//! the server image outside `<data>`:
//!
//! ```text
//! /usr/local/lib/infraternal/infraternal           active CLI image (0755, atomic rename)
//! /usr/local/lib/infraternal/infraternal.previous  kept previous CLI image for rollback (0755)
//! /usr/local/bin/infraternal -> /usr/local/lib/infraternal/infraternal
//! ```
//!
//! **Safety invariants (P7, P8):**
//! - Before touching any file, [`check_link`] verifies that `/usr/local/bin/infraternal` is either
//!   missing or a symlink pointing to an infraternal release (the active CLI path, or a file named
//!   `infraternal`, `live`, or `current` inside the CLI image folder or a system install folder such
//!   as `/opt/infraternal`, judged by full path, never by folder name; #805). A regular file,
//!   directory, or symlink to a foreign target is refused loudly and left untouched.
//! - Every write goes through [`crate::cli_swap`], the publish a system `server init` uses too:
//!   one publish at a time under an `flock` of `lib_dir`, a fresh `0755`, labelled, synced copy
//!   renamed into place, the replaced copy kept as `infraternal.previous`, and every change put
//!   back if a later step fails. A copy with the same bytes that already is `0755` and labelled
//!   is never touched, and `infraternal.previous` is never clobbered by an identical copy; any
//!   other identical copy is replaced by a fresh one, never `chmod`ed or relabelled in place.
use crate::cli_swap::{self, Failure, Held, Link, Steps, Target};
use std::{
    fmt,
    fs::File,
    io,
    os::fd::{AsFd as _, OwnedFd},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

/// Default directory for the world-executable CLI image and its rollback copy.
pub const SYSTEM_LIB_DIR: &str = "/usr/local/lib/infraternal";
/// Default symlink on `PATH` for system-wide server installs.
pub const SYSTEM_PATH_LINK: &str = "/usr/local/bin/infraternal";
/// File name of the active world-executable CLI image inside [`CliPaths::lib_dir`].
pub const ACTIVE_NAME: &str = "infraternal";
/// File name of the previous CLI image kept for rollback inside [`CliPaths::lib_dir`].
pub const PREVIOUS_NAME: &str = "infraternal.previous";

/// Filesystem locations for the world-executable CLI image and its `PATH` symlink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliPaths {
    /// Directory holding the active and previous CLI images (production: [`SYSTEM_LIB_DIR`]).
    pub lib_dir: PathBuf,
    /// Symlink on `PATH` pointing at the active CLI image (production: [`SYSTEM_PATH_LINK`]).
    pub path_link: PathBuf,
}

impl CliPaths {
    /// The production system-wide paths (`/usr/local/lib/infraternal` and `/usr/local/bin/infraternal`).
    #[must_use]
    pub fn system() -> Self {
        Self {
            lib_dir: PathBuf::from(SYSTEM_LIB_DIR),
            path_link: PathBuf::from(SYSTEM_PATH_LINK),
        }
    }

    /// Path of the active world-executable CLI image (`<lib_dir>/infraternal`).
    #[must_use]
    pub fn active(&self) -> PathBuf {
        self.lib_dir.join(ACTIVE_NAME)
    }

    /// Path of the previous CLI image kept for rollback (`<lib_dir>/infraternal.previous`).
    #[must_use]
    pub fn previous(&self) -> PathBuf {
        self.lib_dir.join(PREVIOUS_NAME)
    }
}

/// What [`check_link`] found at [`CliPaths::path_link`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkStatus {
    /// The symlink does not exist yet and may be created.
    Missing,
    /// The symlink already points at [`CliPaths::active`].
    Current,
    /// The symlink points at another infraternal release (`target`) and may be re-pointed.
    Ours(PathBuf),
}

/// What [`publish`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Replaced the active CLI image with the new release and ensured the `PATH` symlink points to it.
    Updated {
        /// Whether an existing active image was preserved in `infraternal.previous`.
        previous_saved: bool,
    },
    /// The active CLI image already had identical bytes; ensured the `PATH` symlink without
    /// touching `infraternal.previous`. A copy whose permissions or label did not conform may
    /// have been replaced by a fresh inode rather than changed in place.
    Unchanged,
}

/// What [`restore`] did during a rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Restored `infraternal.previous` atomically over the active CLI image.
    RestoredPrevious,
    /// `infraternal.previous` was absent, so the active CLI image was restored from the fallback
    /// image (for example `<data>/updates/previous/infraternal`).
    RestoredFromFallback,
    /// Neither `infraternal.previous` nor a fallback image existed; nothing changed.
    NoPrevious,
}

/// Why publishing or restoring the world-executable CLI image was refused or failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliLinkError {
    /// [`CliPaths::path_link`] already exists and is not an infraternal symlink.
    Foreign {
        /// The offending link path.
        link: PathBuf,
        /// Plain-language explanation of why it was refused.
        reason: String,
    },
    /// [`CliPaths::active`] exists but is not a regular file owned by this account that group
    /// or others can't change.
    UnsafeImage {
        /// The offending image path.
        path: PathBuf,
        /// Plain-language explanation of why it was refused.
        reason: &'static str,
    },
    /// [`CliPaths::lib_dir`] is not a safe directory owned by this account.
    UnsafeDir {
        /// The unsafe directory path.
        path: PathBuf,
        /// Plain-language explanation of what is unsafe.
        reason: &'static str,
    },
    /// Labeling the staged executable for `SELinux` (`bin_t`) failed.
    Label(String),
    /// A step failed, and putting back what it changed failed too; the text names both.
    Unrestored(String),
    /// A filesystem operation failed.
    Io {
        /// Which step failed.
        context: &'static str,
        /// Underlying OS error text.
        detail: String,
    },
}

impl fmt::Display for CliLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Foreign { link, reason } => {
                write!(f, "refusing to replace {}: {reason}", link.display())
            }
            Self::UnsafeImage { path, reason } => {
                write!(f, "refusing to replace {}: {reason}", path.display())
            }
            Self::UnsafeDir { path, reason } => {
                write!(f, "refusing to use {}: {reason}", path.display())
            }
            Self::Label(detail) => write!(f, "could not label CLI image for SELinux: {detail}"),
            Self::Unrestored(detail) => f.write_str(detail),
            Self::Io { context, detail } => write!(f, "{context}: {detail}"),
        }
    }
}

impl std::error::Error for CliLinkError {}

/// Inspect [`CliPaths::path_link`] without changing anything and refuse foreign entries loudly.
///
/// Only a missing entry, a symlink to [`CliPaths::active`], or a symlink to an infraternal
/// release (`infraternal`, `live`, or `current` inside the CLI image folder or a system install
/// folder such as `/opt/infraternal`, judged by full path) is accepted. Regular files, directories,
/// and symlinks to other programs return [`CliLinkError::Foreign`].
/// # Errors
/// Returns [`CliLinkError::Foreign`] when `path_link` is not ours, or [`CliLinkError::Io`] when
/// its metadata cannot be read.
pub fn check_link(paths: &CliPaths) -> Result<LinkStatus, CliLinkError> {
    check_link_owned_by(paths, link_owner())
}

/// The account whose symlink [`check_link`] treats as this process's own.
fn link_owner() -> u32 {
    #[cfg(test)]
    if let Some(owner) = TEST_LINK_OWNER.get() {
        return owner;
    }
    nix::unistd::geteuid().as_raw()
}

#[cfg(test)]
thread_local! {
    /// The link owner a test on this thread assumes instead of the process effective UID, so
    /// an unprivileged test can stand in for a link another account owns (#1062).
    static TEST_LINK_OWNER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Inspect [`CliPaths::path_link`] as [`check_link`] does, treating a symlink owned by `owner`
/// as this process's own. Production always passes the effective UID via [`check_link`]; crate
/// tests stand in for another account via `TEST_LINK_OWNER`.
///
/// # Errors
/// The same refusals as [`check_link`].
pub(crate) fn check_link_owned_by(
    paths: &CliPaths,
    owner: u32,
) -> Result<LinkStatus, CliLinkError> {
    let active = paths.active();
    match std::fs::symlink_metadata(&paths.path_link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let Ok(raw) = std::fs::read_link(&paths.path_link) else {
                return Err(CliLinkError::Foreign {
                    link: paths.path_link.clone(),
                    reason: "symlink target could not be read".to_owned(),
                });
            };
            // Only the exact raw target bytes, owned by this account, are the link `up` and
            // `server init` keep. `Path` equality skips a trailing slash and `.` components.
            if raw.as_os_str() == active.as_os_str() && meta.uid() == owner {
                return Ok(LinkStatus::Current);
            }
            let Some(target) = normalize_link_target(&paths.path_link, raw) else {
                return Err(CliLinkError::Foreign {
                    link: paths.path_link.clone(),
                    reason: "symlink target could not be read".to_owned(),
                });
            };
            if points_at_ours(&target, paths) {
                return Ok(LinkStatus::Ours(target));
            }
            Err(CliLinkError::Foreign {
                link: paths.path_link.clone(),
                reason: format!(
                    "points to {}, which is not an infraternal release",
                    target.display()
                ),
            })
        }
        Ok(_) => Err(CliLinkError::Foreign {
            link: paths.path_link.clone(),
            reason: "is not a symlink (refusing to overwrite a foreign file or directory)"
                .to_owned(),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(LinkStatus::Missing),
        Err(error) => Err(io_err("could not inspect CLI PATH link", &error)),
    }
}

/// Publish `source` as a world-executable (`0755`) copy at [`CliPaths::active`], keep any
/// prior active copy at [`CliPaths::previous`], label it via `steps`, and ensure
/// [`CliPaths::path_link`] points to it, through [`cli_swap::publish`].
///
/// Checks [`check_link`] first so a foreign `/usr/local/bin/infraternal` aborts loudly before any
/// directory or file is touched, then again under the publish lock. Re-publishing identical
/// bytes over a conforming copy leaves it and `infraternal.previous` untouched.
/// # Errors
/// Returns [`CliLinkError`] if `path_link` is foreign, `lib_dir` is unsafe, labeling fails, or
/// any filesystem step fails (with [`CliLinkError::Unrestored`] when undoing it failed too).
pub fn publish(
    source: &Path,
    paths: &CliPaths,
    steps: &Steps<'_>,
) -> Result<PublishOutcome, CliLinkError> {
    check_link(paths)?;
    ensure_lib_dir(&paths.lib_dir)?;
    let source_file = open_regular_nofollow(source, "could not open release image")?;
    let folders = Folders::open(paths)?;
    let _lock = folders.lock()?;
    let link = link_under_lock(paths)?;
    let existing = folders.active_copy()?;
    folders.publish(&source_file, existing.as_ref(), link, steps)
}

/// Restore the previous CLI image on rollback, through [`cli_swap::publish`].
///
/// Checks [`check_link`] first and refuses foreign entries loudly without modifying anything.
/// When [`CliPaths::previous`] exists as a regular file owned by this account, a fresh copy of
/// it replaces [`CliPaths::active`], and the image rolled back from becomes the new
/// `infraternal.previous`. Otherwise, if `fallback_source` is provided (for example
/// `<data>/updates/previous/infraternal`, covering the first rollback after upgrading from a
/// release that predated this feature), that image is published the same way.
/// # Errors
/// Returns [`CliLinkError`] if `path_link` is foreign, `lib_dir` is unsafe, labeling fails, or
/// any filesystem step fails.
pub fn restore(
    paths: &CliPaths,
    fallback_source: Option<&Path>,
    steps: &Steps<'_>,
) -> Result<RestoreOutcome, CliLinkError> {
    check_link(paths)?;
    let fallback = fallback_source.filter(|source| std::fs::symlink_metadata(source).is_ok());
    if fallback.is_none() && open_owned_regular_if_present(&paths.previous())?.is_none() {
        return Ok(RestoreOutcome::NoPrevious);
    }
    ensure_lib_dir(&paths.lib_dir)?;
    let folders = Folders::open(paths)?;
    let _lock = folders.lock()?;
    let link = link_under_lock(paths)?;
    let (source, outcome) = match (folders.owned(PREVIOUS_NAME)?, fallback) {
        (Some(previous), _) => (previous, RestoreOutcome::RestoredPrevious),
        (None, Some(source)) => (
            open_regular_nofollow(source, "could not open fallback previous image")?,
            RestoreOutcome::RestoredFromFallback,
        ),
        (None, None) => return Ok(RestoreOutcome::NoPrevious),
    };
    let existing = folders.active_copy()?;
    folders.publish(&source, existing.as_ref(), link, steps)?;
    Ok(outcome)
}

/// [`check_link`] again under the publish lock, as the link step needs it.
fn link_under_lock(paths: &CliPaths) -> Result<Link, CliLinkError> {
    Ok(match check_link(paths)? {
        LinkStatus::Missing => Link::Missing,
        LinkStatus::Current => Link::Current,
        LinkStatus::Ours(_) => Link::Ours,
    })
}

/// The held `lib_dir` and the `PATH` link location a publish writes to.
struct Folders<'a> {
    /// The paths they were opened from, for messages and the link's target.
    paths: &'a CliPaths,
    /// `lib_dir`, opened without following a link, and checked again on the descriptor.
    lib: OwnedFd,
    /// Where the `PATH` link's folder is; created and opened only after every refusal check passes.
    bin_path: &'a Path,
    /// The link's name in `bin_path`.
    link_name: &'a std::ffi::OsStr,
    /// What the link names: [`CliPaths::active`].
    active: PathBuf,
}

impl<'a> Folders<'a> {
    /// Open `lib_dir` and validate `path_link`'s parent and name without creating or changing the
    /// `PATH` link folder yet. `lib_dir` must already be safe ([`ensure_lib_dir`]); it is checked
    /// again on the descriptor, so a swap after that check is refused.
    fn open(paths: &'a CliPaths) -> Result<Self, CliLinkError> {
        let lib = open_folder(&paths.lib_dir, true)
            .map_err(|error| io_err("could not open CLI image directory", &error))?;
        let stat = nix::sys::stat::fstat(&lib).map_err(|error| {
            io_err(
                "could not inspect CLI image directory",
                &io::Error::from(error),
            )
        })?;
        if stat.st_uid != nix::unistd::geteuid().as_raw() || stat.st_mode & 0o022 != 0 {
            return Err(CliLinkError::UnsafeDir {
                path: paths.lib_dir.clone(),
                reason: "changed while it was checked",
            });
        }
        let (Some(bin_path), Some(link_name)) =
            (paths.path_link.parent(), paths.path_link.file_name())
        else {
            return Err(CliLinkError::Io {
                context: "could not create CLI PATH link",
                detail: "link path has no parent directory".to_owned(),
            });
        };
        Ok(Self {
            paths,
            lib,
            bin_path,
            link_name,
            active: paths.active(),
        })
    }

    /// Take the publish lock on `lib_dir`, shared with `server init` ([`cli_swap::lock`]).
    fn lock(&self) -> Result<cli_swap::Lock, CliLinkError> {
        cli_swap::lock(self.held_lib())
            .map_err(|error| io_err("could not lock CLI image directory", &error))
    }

    /// `lib_dir` as the shared publish takes it.
    fn held_lib(&self) -> Held<'_> {
        Held {
            fd: self.lib.as_fd(),
            path: &self.paths.lib_dir,
        }
    }

    /// The active copy in `lib_dir` when it is a regular file owned by this account that others
    /// cannot change, opened without following a link; `Ok(None)` when it is absent. Any other
    /// entry is refused like `server init` refuses a foreign copy, so a publish and its undo
    /// can never overwrite or delete an entry we do not own.
    fn active_copy(&self) -> Result<Option<File>, CliLinkError> {
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag};
        use nix::sys::stat::{Mode, fstat, fstatat};
        let shown = &self.active;
        let stat = match fstatat(&self.lib, ACTIVE_NAME, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::ENOENT) => return Ok(None),
            Err(error) => {
                return Err(io_err(
                    "could not inspect existing CLI image",
                    &io::Error::from(error),
                ));
            }
        };
        let how = if stat.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG {
            "is not a regular file"
        } else if stat.st_uid != nix::unistd::geteuid().as_raw() {
            "belongs to another account"
        } else if stat.st_mode & 0o022 != 0 {
            "can be changed by group or others"
        } else {
            let fd = nix::fcntl::openat(
                &self.lib,
                ACTIVE_NAME,
                OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| {
                io_err("could not open existing CLI image", &io::Error::from(error))
            })?;
            let file = File::from(fd);
            let now = fstat(&file).map_err(|error| {
                io_err(
                    "could not inspect existing CLI image",
                    &io::Error::from(error),
                )
            })?;
            if (now.st_dev, now.st_ino) != (stat.st_dev, stat.st_ino) {
                return Err(io_err(
                    "could not open existing CLI image",
                    &io::Error::other("the CLI image changed while it was checked"),
                ));
            }
            return Ok(Some(file));
        };
        Err(CliLinkError::UnsafeImage {
            path: shown.clone(),
            reason: how,
        })
    }

    /// `name` in `lib_dir` when it is a regular file owned by this account, opened without
    /// following a link; `None` for anything else.
    fn owned(&self, name: &str) -> Result<Option<File>, CliLinkError> {
        use nix::fcntl::OFlag;
        let fd = match nix::fcntl::openat(
            &self.lib,
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ENOENT | nix::errno::Errno::ELOOP) => return Ok(None),
            Err(error) => {
                return Err(io_err(
                    "could not open existing CLI image",
                    &io::Error::from(error),
                ));
            }
        };
        let file = File::from(fd);
        let meta = file
            .metadata()
            .map_err(|error| io_err("could not inspect existing CLI image", &error))?;
        Ok((meta.is_file() && meta.uid() == nix::unistd::geteuid().as_raw()).then_some(file))
    }

    /// Publish `source` over `existing` and point the link at it ([`cli_swap::publish`]).
    ///
    /// Every refusal check (`check_link`, `ensure_lib_dir`, `active_copy`) has already passed.
    /// The `PATH` link folder is created or opened before widening `lib_dir` to `0755`, so a
    /// failure opening or creating the link folder leaves `lib_dir`'s permissions unchanged.
    fn publish(
        &self,
        source: &File,
        existing: Option<&File>,
        link: Link,
        steps: &Steps<'_>,
    ) -> Result<PublishOutcome, CliLinkError> {
        let bin = ensure_bin_dir(self.bin_path)?;
        widen_lib_dir(&self.lib)?;
        let target = Target {
            lib: self.held_lib(),
            bin: Held {
                fd: bin.as_fd(),
                path: self.bin_path,
            },
            link_name: self.link_name,
            link_to: &self.active,
        };
        cli_swap::publish(source, &target, existing, link, steps).map_err(|failure| match failure {
            Failure::Label(detail) => CliLinkError::Label(detail),
            Failure::Failed(detail) => CliLinkError::Io {
                context: "could not publish CLI image",
                detail,
            },
            Failure::Unrestored(detail) => CliLinkError::Unrestored(detail),
        })
    }
}

/// Widen an already-open `lib_dir` descriptor to `0755` when its current mode differs.
fn widen_lib_dir(lib: &OwnedFd) -> Result<(), CliLinkError> {
    let stat = nix::sys::stat::fstat(lib).map_err(|error| {
        io_err(
            "could not inspect CLI image directory",
            &io::Error::from(error),
        )
    })?;
    if stat.st_mode & 0o777 != 0o755 {
        nix::sys::stat::fchmod(lib, nix::sys::stat::Mode::from_bits_truncate(0o755)).map_err(
            |error| {
                io_err(
                    "could not set permissions on CLI image directory",
                    &io::Error::from(error),
                )
            },
        )?;
    }
    Ok(())
}

/// Create `bin_path` (`0755`) if it does not exist yet and open it as a directory.
fn ensure_bin_dir(bin_path: &Path) -> Result<OwnedFd, CliLinkError> {
    if std::fs::symlink_metadata(bin_path).is_err() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .recursive(true)
            .create(bin_path)
            .map_err(|error| io_err("could not create CLI PATH link directory", &error))?;
    }
    open_folder(bin_path, false)
        .map_err(|error| io_err("could not open CLI PATH link directory", &error))
}

/// Open the folder at `path` read-only, as a directory; with `no_follow`, a link as its last
/// part is refused.
fn open_folder(path: &Path, no_follow: bool) -> io::Result<OwnedFd> {
    let mut flags = nix::libc::O_DIRECTORY | nix::libc::O_CLOEXEC;
    if no_follow {
        flags |= nix::libc::O_NOFOLLOW;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map(OwnedFd::from)
}

/// Whether a link at `link` whose raw target is `target` points at an infraternal release,
/// one [`check_link`] would re-point rather than refuse (`Current` or `Ours`).
///
/// For a caller that reads the link itself relative to a folder it holds open (`server init`
/// on Linux, #1062): `link` is where the link really is, so a relative `target` is taken from
/// its folder, and the same full-path rule as [`check_link`] decides.
#[must_use]
pub fn is_release_target(link: &Path, target: &Path, paths: &CliPaths) -> bool {
    normalize_link_target(link, target.to_owned())
        .is_some_and(|resolved| points_at_ours(&resolved, paths))
}

/// The absolute path the raw `target` of a link at `link` names, with `.` and `..` resolved
/// lexically: a relative target is taken from the link's own folder, as the kernel does.
fn normalize_link_target(link: &Path, target: PathBuf) -> Option<PathBuf> {
    let joined = if target.is_absolute() {
        target
    } else {
        link.parent()?.join(target)
    };
    let mut normal = PathBuf::new();
    for part in joined.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    Some(normal)
}

/// The machine-wide folders a release of ours can be installed in.
///
/// `/opt/infraternal` holds unpacked releases, `/var/lib/infraternal` the
/// system data folder with `bin/` and `updates/` (D17, D395), and
/// `/Library/Application Support/infraternal` its macOS counterpart. Each is
/// a full path: a folder that merely happens to be called `infraternal`
/// elsewhere, such as a user's home, is never one of them (#805).
const SYSTEM_RELEASE_ROOTS: [&str; 3] = [
    "/opt/infraternal",
    "/var/lib/infraternal",
    "/Library/Application Support/infraternal",
];

/// Whether `target` points at an infraternal release binary (ours to re-point).
///
/// Ours means: exactly `paths.active()`, or a file named `infraternal`, `live`
/// or `current` inside `paths.lib_dir` or one of [`SYSTEM_RELEASE_ROOTS`]. The
/// target is judged by where it really is, never by the names of the folders
/// above it: an earlier rule accepted any target with a folder called
/// `infraternal` anywhere in its path, so root would have replaced a link
/// into, for example, `/home/infraternal/` (#805).
fn points_at_ours(target: &Path, paths: &CliPaths) -> bool {
    if target == paths.active() {
        return true;
    }
    let named = target.file_name().is_some_and(|name| {
        ["infraternal", "live", "current"]
            .iter()
            .any(|ours| name == *ours)
    });
    named
        && target.parent().is_some_and(|dir| {
            dir.starts_with(&paths.lib_dir)
                || SYSTEM_RELEASE_ROOTS
                    .iter()
                    .any(|root| dir.starts_with(root))
        })
}

/// Ensure `lib_dir` exists as a real directory owned by this account and not group/world-writable.
/// A missing directory is created `0755`; an existing directory is only validated here and widened
/// to `0755` later in [`Folders::publish`] after every refusal check and link-folder open pass.
fn ensure_lib_dir(lib_dir: &Path) -> Result<(), CliLinkError> {
    match std::fs::symlink_metadata(lib_dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o755)
                .recursive(true)
                .create(lib_dir)
                .map_err(|err| io_err("could not create CLI image directory", &err))?;
            std::fs::set_permissions(lib_dir, std::fs::Permissions::from_mode(0o755))
                .map_err(|err| io_err("could not set permissions on CLI image directory", &err))?;
        }
        Err(error) => return Err(io_err("could not inspect CLI image directory", &error)),
        Ok(_) => {}
    }
    let meta = std::fs::symlink_metadata(lib_dir)
        .map_err(|err| io_err("could not inspect CLI image directory", &err))?;
    if !meta.is_dir() {
        return Err(CliLinkError::UnsafeDir {
            path: lib_dir.to_owned(),
            reason: "is not a real directory",
        });
    }
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(CliLinkError::UnsafeDir {
            path: lib_dir.to_owned(),
            reason: "is not owned by this account",
        });
    }
    if meta.mode() & 0o022 != 0 {
        return Err(CliLinkError::UnsafeDir {
            path: lib_dir.to_owned(),
            reason: "is writable by group or others",
        });
    }
    Ok(())
}

/// Open `path` read-only without following a final symlink and verify it is a regular file.
fn open_regular_nofollow(path: &Path, context: &'static str) -> Result<File, CliLinkError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| io_err(context, &error))?;
    let meta = file.metadata().map_err(|error| io_err(context, &error))?;
    if !meta.is_file() {
        return Err(CliLinkError::Io {
            context,
            detail: "source is not a regular file".to_owned(),
        });
    }
    Ok(file)
}

/// Open `path` if it exists as a regular file owned by the effective UID (not a symlink).
fn open_owned_regular_if_present(path: &Path) -> Result<Option<File>, CliLinkError> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(nix::libc::ELOOP) => return Ok(None),
        Err(error) => return Err(io_err("could not open existing CLI image", &error)),
    };
    let meta = file
        .metadata()
        .map_err(|error| io_err("could not inspect existing CLI image", &error))?;
    if meta.is_file() && meta.uid() == nix::unistd::geteuid().as_raw() {
        Ok(Some(file))
    } else {
        Ok(None)
    }
}

/// Wrap an `io::Error` into [`CliLinkError::Io`].
fn io_err(context: &'static str, error: &io::Error) -> CliLinkError {
    CliLinkError::Io {
        context,
        detail: error.to_string(),
    }
}

/// Unit tests for publishing, foreign-link refusal, labeling, and rollback restore.
#[cfg(test)]
#[path = "cli_link_tests.rs"]
mod tests;
