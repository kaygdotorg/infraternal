//! Folders held open by a handle, and moves between them that never follow a link (#801 L1; #901).
//! A set aside on Linux (`up::install::set_aside`) and on macOS
//! uses these to check every folder it works in once, keep it open, and name entries only
//! relative to the open folder, so no folder can be swapped for a link in between.
//!
//! A [`Folder`] is a real folder (never a link), owned by the expected owner (root), that
//! group and others cannot write to. [`move_entry`] moves one entry between two of them,
//! checking that it is still the entry checked earlier (device and inode), before and after;
//! across filesystems it copies a file or makes a link again, syncs the copy and its folder,
//! checks the source once more and only then removes it. A folder never crosses filesystems.

use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat, readlinkat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fchmod, fstat, fstatat, mkdirat};
use nix::unistd::{UnlinkatFlags, fchown, fsync, symlinkat, unlinkat};

/// The name every retired folder starts with, followed by its number. The Linux link helper
/// keeps retired folders by this prefix (`up_link_helper::RETIRED_PREFIX`); a test holds the
/// two equal.
pub(in crate::up) const RETIRED_PREFIX: &str = "retired-";
/// The most retired folders one pending join keeps before a set aside is refused; each one
/// is a whole earlier install, so reaching it means something keeps going wrong.
const MAX_RETIRED: u32 = 64;

/// The device and inode of `stat`, the identity a move checks. The two fields have other
/// types on macOS (a signed device number), so every comparison goes through here.
#[cfg(target_os = "linux")]
pub(in crate::up) fn identity(stat: &FileStat) -> (u64, u64) {
    (stat.st_dev, stat.st_ino)
}

/// The device and inode of `stat`, the identity a move checks. On macOS the device number is
/// a signed 32-bit value; it is widened with its sign, as the standard library's
/// `MetadataExt::dev()` does, so an identity from here equals one read through `std` (the
/// install journal's records are) even for a negative device number.
#[cfg(target_os = "macos")]
pub(in crate::up) fn identity(stat: &FileStat) -> (u64, u64) {
    (i64::from(stat.st_dev).cast_unsigned(), stat.st_ino)
}

/// The pending join folder `name` in `parent`, made 0700 when missing and `create` is set,
/// and checked to be private (no group or other access). Linux keeps it inside the data
/// folder (`join`); macOS beside it.
///
/// # Errors
/// The folder can't be made or opened, or isn't private.
pub(in crate::up) fn open_join(
    parent: &Folder,
    name: &str,
    owner: u32,
    create: bool,
) -> io::Result<Option<Folder>> {
    if create {
        match mkdirat(&parent.fd, name, Mode::from_bits_truncate(0o700)) {
            Ok(()) => fsync(&parent.fd)?,
            Err(Errno::EEXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    let Some(join) = open_folder(parent, name, owner)? else {
        return Ok(None);
    };
    if fstat(&join.fd)?.st_mode & 0o077 != 0 {
        return Err(untrusted(&join.path));
    }
    Ok(Some(join))
}

/// A folder held open by a handle, checked once: a real folder (never a link), owned by the
/// install's owner (root), not writable by group or others. Every later step names entries
/// relative to the handle.
///
/// `server init` holds these too, to publish the system command (`install::cli`, #1062).
pub(crate) struct Folder {
    /// The open folder.
    pub(crate) fd: OwnedFd,
    /// Its path, only for messages.
    pub(crate) path: PathBuf,
    /// Its filesystem, to tell a rename from a copy.
    pub(in crate::up) device: u64,
}

/// The error for a folder or entry that is not what a set aside may trust.
///
/// It carries the path as an [`Untrusted`], so a caller other than `up` can find which
/// folder failed ([`untrusted_path`]) and say so in its own words.
pub(in crate::up) fn untrusted(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        Untrusted {
            path: path.to_owned(),
        },
    )
}

/// A folder or entry a walk found that is not one only root can change: a link, not a
/// folder, another account's, or writable by group or others. Its text is `up`'s sentence.
#[derive(Debug)]
pub(crate) struct Untrusted {
    /// The folder or entry that failed the check.
    path: PathBuf,
}

impl std::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} isn't a folder or file owned by root that only root can change, so up won't set anything aside. Nothing was changed.",
            self.path.display()
        )
    }
}

impl std::error::Error for Untrusted {}

/// The folder or entry an error from a walk names as untrusted ([`untrusted`]), or `None`
/// when the error is any other failure.
#[cfg_attr(
    not(all(feature = "release", target_os = "linux")),
    expect(
        dead_code,
        reason = "only a Linux server build publishes the system command (install::cli)"
    )
)]
pub(crate) fn untrusted_path(error: &io::Error) -> Option<&Path> {
    error
        .get_ref()?
        .downcast_ref::<Untrusted>()
        .map(|untrusted| untrusted.path.as_path())
}

/// The flags every folder is opened with: read only, a folder, never through a link.
pub(in crate::up) fn folder_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

/// Whether `stat` is of the kind `kind` (`libc::S_IFDIR` and so on).
pub(crate) fn is(stat: &FileStat, kind: libc::mode_t) -> bool {
    stat.st_mode & libc::S_IFMT == kind
}

/// Check the open folder `fd` at `path` (see [`Folder`]).
pub(in crate::up) fn checked(fd: OwnedFd, path: PathBuf, owner: u32) -> io::Result<Folder> {
    checked_owned(fd, path, &[owner])
}

/// [`checked`], with any of `owners` as the folder's owner: a folder, not writable by group
/// or others, owned by one of them.
pub(in crate::up) fn checked_owned(
    fd: OwnedFd,
    path: PathBuf,
    owners: &[u32],
) -> io::Result<Folder> {
    let stat = fstat(&fd)?;
    if !is(&stat, libc::S_IFDIR) || !owners.contains(&stat.st_uid) || stat.st_mode & 0o022 != 0 {
        return Err(untrusted(&path));
    }
    Ok(Folder {
        fd,
        path,
        device: identity(&stat).0,
    })
}

/// Open the root folder `root` (`/` in production) as a trusted [`Folder`].
pub(crate) fn open_root(root: &Path, owner: u32) -> io::Result<Folder> {
    open_root_owned(root, &[owner])
}

/// [`open_root`], with any of `owners` as its owner ([`checked_owned`]).
pub(in crate::up) fn open_root_owned(root: &Path, owners: &[u32]) -> io::Result<Folder> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)?;
    checked_owned(OwnedFd::from(file), root.to_owned(), owners)
}

/// Open the folder `name` in `parent` as a trusted [`Folder`], or `None` when there is none.
pub(in crate::up) fn open_folder(
    parent: &Folder,
    name: &str,
    owner: u32,
) -> io::Result<Option<Folder>> {
    open_folder_owned(parent, name, &[owner])
}

/// [`open_folder`], with any of `owners` as its owner ([`checked_owned`]).
pub(in crate::up) fn open_folder_owned(
    parent: &Folder,
    name: &str,
    owners: &[u32],
) -> io::Result<Option<Folder>> {
    match openat(&parent.fd, name, folder_flags(), Mode::empty()) {
        Ok(fd) => checked_owned(fd, parent.path.join(name), owners).map(Some),
        Err(Errno::ENOENT) => Ok(None),
        Err(Errno::ELOOP | Errno::ENOTDIR) => Err(untrusted(&parent.path.join(name))),
        Err(errno) => Err(errno.into()),
    }
}

/// Walk `relative` from `from`, one trusted folder at a time; `None` when one is missing.
///
/// Every folder up to the first missing one is checked, so a `None` still means nothing on
/// the way was a link or a folder another account can change.
pub(crate) fn walk(from: &Folder, relative: &str, owner: u32) -> io::Result<Option<Folder>> {
    walk_owned(from, relative, &[owner])
}

/// [`walk`], with any of `owners` as each folder's owner ([`checked_owned`]).
pub(in crate::up) fn walk_owned(
    from: &Folder,
    relative: &str,
    owners: &[u32],
) -> io::Result<Option<Folder>> {
    let mut names = relative.split('/');
    let Some(first) = names.next() else {
        return Ok(None);
    };
    let Some(mut folder) = open_folder_owned(from, first, owners)? else {
        return Ok(None);
    };
    for name in names {
        match open_folder_owned(&folder, name, owners)? {
            Some(next) => folder = next,
            None => return Ok(None),
        }
    }
    Ok(Some(folder))
}

/// [`walk`], making each missing folder on the way: `0755`, owned by the account running
/// this (root in production), and checked as [`open_folder`] checks it once it is there.
///
/// `server init` uses it to publish the system command (#1062). A folder that is there but
/// isn't one only root can change stops the walk before anything below it is made; the
/// folders made before a later failure stay, empty and root's.
///
/// # Errors
/// A folder on the way is untrusted ([`untrusted_path`] names it), or can't be made or
/// opened.
#[cfg_attr(
    not(all(feature = "release", target_os = "linux")),
    expect(
        dead_code,
        reason = "only a Linux server build publishes the system command (install::cli)"
    )
)]
pub(crate) fn walk_making(from: &Folder, relative: &str, owner: u32) -> io::Result<Folder> {
    let mut reached: Option<Folder> = None;
    for name in relative.split('/') {
        let parent = reached.as_ref().unwrap_or(from);
        let next = if let Some(next) = open_folder(parent, name, owner)? {
            next
        } else {
            match mkdirat(&parent.fd, name, Mode::from_bits_truncate(0o755)) {
                Ok(()) => fsync(&parent.fd)?,
                Err(Errno::EEXIST) => {}
                Err(errno) => return Err(errno.into()),
            }
            let made = open_folder(parent, name, owner)?.ok_or(Errno::ENOENT)?;
            // A process mask may have taken bits away; others must reach the command.
            fchmod(&made.fd, Mode::from_bits_truncate(0o755))?;
            made
        };
        reached = Some(next);
    }
    reached.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
}

/// What an install file is, which decides how it may move.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::up) enum Kind {
    /// A folder: renamed only, on the same filesystem.
    Folder,
    /// A regular file: renamed, or copied with its bytes.
    #[cfg_attr(
        target_os = "macos",
        expect(
            dead_code,
            reason = "a Mac sets aside only folders (up::macos::set_aside); files and links move on Linux"
        )
    )]
    File,
    /// A link: renamed, or made again with the same target.
    #[cfg_attr(
        target_os = "macos",
        expect(
            dead_code,
            reason = "a Mac sets aside only folders (up::macos::set_aside); files and links move on Linux"
        )
    )]
    Link,
}

/// The entry `name` in `folder`, not following a link, or `None` when there is none.
pub(crate) fn stat_at(folder: &Folder, name: &str) -> io::Result<Option<FileStat>> {
    match fstatat(&folder.fd, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::ENOENT) => Ok(None),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether the link `name` in `folder` points at one of `targets`.
#[cfg_attr(
    target_os = "macos",
    expect(
        dead_code,
        reason = "only Linux's set aside proves a unit's enablement links (up::install::set_aside)"
    )
)]
pub(in crate::up) fn link_points_at(
    folder: &Folder,
    name: &str,
    targets: &[&str],
) -> io::Result<bool> {
    let target = readlinkat(&folder.fd, name)?;
    Ok(targets
        .iter()
        .any(|expected| target.as_os_str() == std::ffi::OsStr::new(expected)))
}

/// Make the next free `retired-<n>` in the pending join, 0700 and this owner's.
pub(in crate::up) fn make_retired(join: &Folder, owner: u32) -> io::Result<Folder> {
    for number in 1..=MAX_RETIRED {
        let name = format!("{RETIRED_PREFIX}{number}");
        match mkdirat(&join.fd, name.as_str(), Mode::from_bits_truncate(0o700)) {
            Ok(()) => {
                let fd = openat(&join.fd, name.as_str(), folder_flags(), Mode::empty())?;
                fchown(
                    &fd,
                    Some(nix::unistd::Uid::from_raw(owner)),
                    Some(nix::unistd::getegid()),
                )?;
                fchmod(&fd, Mode::from_bits_truncate(0o700))?;
                fsync(&fd)?;
                fsync(&join.fd)?;
                return checked(fd, join.path.join(name), owner);
            }
            Err(Errno::EEXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    Err(io::Error::other(format!(
        "{} already holds {MAX_RETIRED} retired installs; report this before you run infraternal up again",
        join.path.display()
    )))
}

/// The error for an entry that changed after it was checked.
pub(in crate::up) fn changed(path: &Path) -> io::Error {
    io::Error::other(format!(
        "{} changed while up was setting it aside, so up stopped. Run the same command again.",
        path.display()
    ))
}

/// Move `name` in `from`, a `kind` with identity `checked_as`, to `to_name` in `to`; returns the
/// identity it has there. The entry must still be the one checked, before and after a rename;
/// across filesystems a link is made again and a file copied (0600, synced), the destination
/// folder synced, the source checked once more, and only then removed (#901).
pub(in crate::up) fn move_entry(
    from: &Folder,
    name: &str,
    to: &Folder,
    to_name: &str,
    kind: Kind,
    checked_as: (u64, u64),
) -> io::Result<(u64, u64)> {
    let path = from.path.join(name);
    let still = |folder: &Folder, name: &str, expected: (u64, u64)| -> io::Result<()> {
        match stat_at(folder, name)? {
            Some(stat) if identity(&stat) == expected => Ok(()),
            _ => Err(changed(&path)),
        }
    };
    still(from, name, checked_as)?;
    // Never over an existing name (#901): RENAME_NOREPLACE on Linux,
    // RENAME_EXCL on macOS. A plain rename would replace whatever appeared at `to_name`.
    match rustix::fs::renameat_with(
        &from.fd,
        name,
        &to.fd,
        to_name,
        rustix::fs::RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            fsync(&to.fd)?;
            fsync(&from.fd)?;
            still(to, to_name, checked_as)?;
            return Ok(checked_as);
        }
        Err(rustix::io::Errno::XDEV) => {}
        Err(errno) => return Err(errno.into()),
    }
    match kind {
        Kind::Link => {
            let target = readlinkat(&from.fd, name)?;
            symlinkat(target.as_os_str(), &to.fd, to_name)?;
        }
        Kind::File => {
            let source = openat(
                &from.fd,
                name,
                OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                Mode::empty(),
            )?;
            let opened = fstat(&source)?;
            if identity(&opened) != checked_as || !is(&opened, libc::S_IFREG) {
                return Err(changed(&path));
            }
            let copy = openat(
                &to.fd,
                to_name,
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )?;
            let mut copy = std::fs::File::from(copy);
            io::copy(&mut std::fs::File::from(source), &mut copy)?;
            copy.sync_all()?;
        }
        Kind::Folder => {
            return Err(io::Error::other(format!(
                "{} is on another filesystem than the pending join, so up won't set it aside",
                path.display()
            )));
        }
    }
    fsync(&to.fd)?;
    still(from, name, checked_as)?;
    unlinkat(&from.fd, name, UnlinkatFlags::NoRemoveDir)?;
    fsync(&from.fd)?;
    let moved = stat_at(to, to_name)?.ok_or_else(|| changed(&path))?;
    Ok(self::identity(&moved))
}

/// Checks that these helpers agree with the link helper that uses them.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    /// The prefix retired folders are made with is the one the link helper keeps.
    #[test]
    fn retired_folders_use_the_prefix_the_helper_keeps() {
        assert_eq!(super::RETIRED_PREFIX, crate::up_link_helper::RETIRED_PREFIX);
    }

    /// A folder is never opened through a link: a link to a folder that would itself pass
    /// every check is refused by name, for a pending join as for any folder, while the
    /// folder it points at opens (r13e survivor: an entry test's other guards hid this).
    #[test]
    fn a_folder_is_never_opened_through_a_link() {
        use std::os::unix::fs::DirBuilderExt as _;
        let root = std::env::temp_dir().join(format!("pin-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("real"))
            .unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        let owner = nix::unistd::geteuid().as_raw();
        let held = super::open_root(&root, owner).unwrap();
        assert!(super::open_folder(&held, "real", owner).unwrap().is_some());
        assert!(
            super::open_join(&held, "real", owner, false)
                .unwrap()
                .is_some()
        );
        for opened in [
            super::open_folder(&held, "link", owner).map(|_| ()),
            super::open_join(&held, "link", owner, false).map(|_| ()),
        ] {
            let error = opened.unwrap_err();
            assert!(error.to_string().contains("link"), "{error}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A move never replaces what is already at the new name. Both
    /// entries stay as they were, and the move fails.
    #[test]
    fn a_move_never_replaces_the_name_it_moves_to() {
        use std::os::unix::fs::DirBuilderExt as _;
        let root = std::env::temp_dir().join(format!("pin-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        for folder in ["from", "to"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(folder))
                .unwrap();
            std::fs::write(root.join(folder).join("entry"), folder).unwrap();
        }
        let owner = nix::unistd::geteuid().as_raw();
        let held = super::open_root(&root, owner).unwrap();
        let from = super::open_folder(&held, "from", owner).unwrap().unwrap();
        let to = super::open_folder(&held, "to", owner).unwrap().unwrap();
        let checked = super::identity(&super::stat_at(&from, "entry").unwrap().unwrap());
        let moved = super::move_entry(&from, "entry", &to, "entry", super::Kind::File, checked);
        assert_eq!(
            moved.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            std::fs::read_to_string(root.join("from/entry")).unwrap(),
            "from"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("to/entry")).unwrap(),
            "to"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
