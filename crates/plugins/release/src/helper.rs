//! The unprivileged server's side of the root release helper (D436, #892).
//!
//! The system server runs as its own account and cannot write the binaries it runs. A
//! small root program, `infraternal __release-install`, installs, commits and drops
//! releases in root's folder `/var/lib/infraternal/releases` for it. This module is how
//! the server asks, and how it reads root's answer and root's record:
//!
//! 1. Watch root's release folder with inotify, so no answer can slip by unseen.
//! 2. Write the request as `updates/request.tmp`, flush it, and rename it to
//!    `updates/request`. The helper's `.path` unit starts on that name, and the rename
//!    means it never reads half a request.
//! 3. Read `result.json` once (the answer may already be there), then wait for the
//!    folder's events until an answer for this request arrives or [`ANSWER_LIMIT`]
//!    passes. Nothing here sleeps: every wait is a `poll` on the inotify descriptor.
//!
//! **Which answer is ours.** Every request carries a fresh id, and the helper copies it
//! into its answer. A request too broken to read gets an answer with an empty id; the
//! server counts that one as its own only when `result.json` is a new file since the
//! request was sent. The old answer is held open by an `O_PATH` handle while the server
//! waits, so its inode cannot be reused for the new one, and "a new file" is exact.
//!
//! **Lock order.** The server calls this while it holds its own `updates/` lock, so the
//! staged files cannot change under the helper. The helper only takes root's
//! `releases/.lock`, never the server's, so the wait cannot deadlock (plan r7 J2).
//!
//! The calls block. Async code runs them on a blocking thread.
use crate::installed::{CURRENT_LINK, Installed, Op, read_installed};
use std::{
    fs::File,
    path::{Path, PathBuf},
    time::Duration,
};

/// Root's release folder on a system install.
pub const SYSTEM_RELEASES: &str = "/var/lib/infraternal/releases";
/// How long the server waits for the helper's answer to one request. A stage copies and
/// verifies a release image of about 30 MB, which takes a few seconds at most.
pub const ANSWER_LIMIT: Duration = Duration::from_mins(1);
/// The temporary name a request is written under before it is renamed into place. Only the
/// Linux request path writes one.
#[cfg(target_os = "linux")]
const REQUEST_TEMP: &str = "request.tmp";

/// Why a request to the helper did not end in [`Verdict::Done`](crate::installed::Verdict::Done).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperError {
    /// This side could not ask: root's folder is missing or unsafe, or the request could
    /// not be written or watched. The text is a fixed sentence.
    Unavailable(&'static str),
    /// The helper refused the request before changing anything, with its reason.
    Refused(String),
    /// The helper failed part way and cleaned up, with its reason.
    Failed(String),
    /// No answer arrived within the limit. The request is withdrawn if it is still there.
    TimedOut,
}

impl HelperError {
    /// A fixed sentence for the update state and the logs: the helper's own reason can
    /// name paths, so only the log line carries it ([`Self::detail`]).
    #[must_use]
    pub fn public(&self) -> &'static str {
        // Matching on the value copies the `'static` sentence out without an explicit `*`
        // (clippy's `explicit_auto_deref`); the other variants' fields are not bound.
        match *self {
            Self::Unavailable(reason) => reason,
            Self::Refused(_) => "the release helper refused the release",
            Self::Failed(_) => "the release helper could not install the release",
            Self::TimedOut => "the release helper did not answer in time",
        }
    }

    /// The helper's own reason, when it gave one.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Refused(reason) | Self::Failed(reason) => Some(reason.as_str()),
            Self::Unavailable(_) | Self::TimedOut => None,
        }
    }
}

/// The server's way to the root release helper: root's release folder, the server's own
/// `updates/` folder where requests go, and the account that must own root's files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Helper {
    /// Root's release folder ([`SYSTEM_RELEASES`] in production).
    releases: PathBuf,
    /// The server's `<data>/updates` folder.
    updates: PathBuf,
    /// Who must own root's folder, its records and its `current` link: root (0) in
    /// production, the test's own account in tests.
    owner: u32,
}

impl Helper {
    /// The production helper for the server whose data folder is `data`.
    #[must_use]
    pub fn system(data: &Path) -> Self {
        Self::new(PathBuf::from(SYSTEM_RELEASES), data.join("updates"), 0)
    }

    /// A helper at any paths, with `owner` in place of root. Tests use their own uid.
    #[must_use]
    pub fn new(releases: PathBuf, updates: PathBuf, owner: u32) -> Self {
        Self {
            releases,
            updates,
            owner,
        }
    }

    /// Root's release folder.
    #[must_use]
    pub fn releases(&self) -> &Path {
        &self.releases
    }

    /// The uid that must own root's folder and everything the server reads from it.
    #[must_use]
    pub fn owner(&self) -> u32 {
        self.owner
    }

    /// Where release `version` keeps its image `artifact`: `releases/<version>/<artifact>`.
    #[must_use]
    pub fn image(&self, version: &str, artifact: &str) -> PathBuf {
        self.releases.join(version).join(artifact)
    }

    /// Open root's release folder and check it: a real folder of `owner` that no group
    /// or other can write.
    fn open_releases(&self) -> Result<File, HelperError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let folder = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&self.releases)
            .map_err(|_| HelperError::Unavailable("root's release folder cannot be opened"))?;
        let safe = folder.metadata().is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == self.owner && metadata.mode() & 0o022 == 0
        });
        if !safe {
            return Err(HelperError::Unavailable(
                "root's release folder is not root's own",
            ));
        }
        Ok(folder)
    }

    /// Root's record of the installed releases, or `None` before root seeded it.
    /// # Errors
    /// Root's folder or record is unsafe or cannot be read.
    pub fn installed(&self) -> Result<Option<Installed>, HelperError> {
        let folder = self.open_releases()?;
        read_installed(&folder, self.owner)
            .map_err(|_| HelperError::Unavailable("root's installed.json cannot be read"))
    }

    /// Whether the helper is set up: root's folder is safe and root has seeded its
    /// record. `server init --system` seeds it only together with the helper's units
    /// (plan r3 F3), so a seeded record means requests will be answered.
    #[must_use]
    pub fn ready(&self) -> bool {
        matches!(self.installed(), Ok(Some(_)))
    }

    /// The release root's `current` link names, when it is a link of `owner` naming one
    /// release folder (`<v>` or `<releases>/<v>`). Anything else reads as `None`.
    #[must_use]
    pub fn current(&self) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let link = self.releases.join(CURRENT_LINK);
        let metadata = std::fs::symlink_metadata(&link).ok()?;
        if !metadata.file_type().is_symlink() || metadata.uid() != self.owner {
            return None;
        }
        let target = std::fs::read_link(&link).ok()?;
        let parent = target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        let name = target.file_name()?.to_str()?;
        (parent.is_none_or(|parent| parent == self.releases.as_path())
            && infraternal_plugin_api::release_version::channel(name).is_some())
        .then(|| name.to_owned())
    }

    /// Only Linux has the helper; elsewhere a request always reports that it cannot ask.
    /// # Errors
    /// Always [`HelperError::Unavailable`].
    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self)]
    pub fn request(&self, op: Op, version: &str, limit: Duration) -> Result<(), HelperError> {
        let _ = (op, version, limit);
        Err(HelperError::Unavailable(
            "the release helper runs only on Linux",
        ))
    }
}

/// The request round trip, which needs inotify and `O_PATH` (Linux only).
#[cfg(target_os = "linux")]
impl Helper {
    /// Ask the helper to run `op` on `version` and wait for its answer, at most `limit`.
    ///
    /// See the module docs for the order of steps. Returns once the helper answered
    /// [`Verdict::Done`](crate::installed::Verdict::Done).
    /// # Errors
    /// See [`HelperError`]. After [`HelperError::TimedOut`] the request is removed if it
    /// is still the one this call wrote, so a late helper run cannot act on it.
    pub fn request(&self, op: Op, version: &str, limit: Duration) -> Result<(), HelperError> {
        use crate::installed::{RESULT_FILE, Request};
        use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
        use std::os::fd::AsRawFd;
        let deadline = std::time::Instant::now() + limit;
        let releases = self.open_releases()?;
        let watch = HelperError::Unavailable("root's release folder cannot be watched");
        let inotify = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC)
            .map_err(|_| watch.clone())?;
        // Watch the folder that was opened and checked, not whatever the path names now.
        let opened = format!("/proc/self/fd/{}", releases.as_raw_fd());
        inotify
            .add_watch(
                opened.as_str(),
                AddWatchFlags::IN_MOVED_TO | AddWatchFlags::IN_CLOSE_WRITE,
            )
            .map_err(|_| watch)?;
        let before = Pinned::at(&releases, RESULT_FILE);
        let id = uuid::Uuid::new_v4().simple().to_string();
        let written = self.write_request(&Request {
            id: id.clone(),
            op,
            version: version.to_owned(),
        })?;
        loop {
            if let Some(outcome) = self.answer_for(&releases, &id, before.as_ref()) {
                return outcome;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                self.withdraw(&written);
                return Err(HelperError::TimedOut);
            }
            wait_for_event(&inotify, left)?;
        }
    }

    /// The outcome in `result.json` when it answers the request `id`: the same id, or an
    /// empty id in a file that is new since `before` was pinned. `None` means keep
    /// waiting, also for a record that cannot be read or parsed yet.
    fn answer_for(
        &self,
        releases: &File,
        id: &str,
        before: Option<&Pinned>,
    ) -> Option<Result<(), HelperError>> {
        use crate::installed::{Answer, RESULT_FILE, Verdict, read_record_identified};
        let record = read_record_identified(releases, RESULT_FILE, self.owner).ok()??;
        let answer = Answer::parse(&record.bytes).ok()?;
        let fresh = before.is_none_or(|old| (old.dev, old.ino) != (record.dev, record.ino));
        if answer.id != id && !(answer.id.is_empty() && fresh) {
            return None;
        }
        Some(match answer.outcome {
            Verdict::Done => Ok(()),
            Verdict::Refused => Err(HelperError::Refused(answer.error.unwrap_or_default())),
            Verdict::Failed => Err(HelperError::Failed(answer.error.unwrap_or_default())),
        })
    }

    /// Write `request` into the server's `updates/` folder: `request.tmp` (new, private,
    /// flushed), renamed to `request`, then the folder flushed. Returns the request file,
    /// still open, so [`Self::withdraw`] removes only this inode.
    fn write_request(&self, request: &crate::installed::Request) -> Result<Pinned, HelperError> {
        use crate::installed::REQUEST_FILE;
        use nix::{
            fcntl::OFlag,
            sys::stat::Mode,
            unistd::{UnlinkatFlags, unlinkat},
        };
        use std::{
            io::Write,
            os::{
                fd::AsFd,
                unix::fs::{MetadataExt, OpenOptionsExt},
            },
        };
        let failed = HelperError::Unavailable("the update request could not be written");
        let updates = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&self.updates)
            .map_err(|_| failed.clone())?;
        let me = nix::unistd::geteuid().as_raw();
        let private = updates.metadata().is_ok_and(|metadata| {
            // Any group or other permission bit makes the folder shared.
            let shared = metadata.mode() & 0o077 != 0;
            metadata.is_dir() && metadata.uid() == me && !shared
        });
        if !private {
            return Err(failed);
        }
        // A request.tmp left by a crash is ours and never renamed; replace it.
        let _ = unlinkat(updates.as_fd(), REQUEST_TEMP, UnlinkatFlags::NoRemoveDir);
        let fd = nix::fcntl::openat(
            updates.as_fd(),
            REQUEST_TEMP,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .map_err(|_| failed.clone())?;
        let mut file = File::from(fd);
        let mut bytes = serde_json::to_vec(request).map_err(|_| failed.clone())?;
        bytes.push(b'\n');
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| failed.clone())?;
        let metadata = file.metadata().map_err(|_| failed.clone())?;
        nix::fcntl::renameat(updates.as_fd(), REQUEST_TEMP, updates.as_fd(), REQUEST_FILE)
            .map_err(|_| failed.clone())?;
        updates.sync_all().map_err(|_| failed)?;
        Ok(Pinned {
            _handle: file,
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }

    /// Remove `updates/request` if it is still the file `written`. A newer request, or
    /// one the helper already took, is left alone.
    fn withdraw(&self, written: &Pinned) {
        use crate::installed::REQUEST_FILE;
        use std::os::unix::fs::MetadataExt;
        let path = self.updates.join(REQUEST_FILE);
        if std::fs::symlink_metadata(&path)
            .is_ok_and(|now| (now.dev(), now.ino()) == (written.dev, written.ino))
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A file held open so its inode stays allocated, with that inode's identity.
#[cfg(target_os = "linux")]
struct Pinned {
    /// Keeps the inode alive; never read through.
    _handle: File,
    /// The device the file lives on.
    dev: u64,
    /// Its inode number.
    ino: u64,
}

#[cfg(target_os = "linux")]
impl Pinned {
    /// Pin whatever `name` is in `folder` with an `O_PATH` handle, or `None` if there is
    /// nothing (or it cannot be opened, which then never counts as the old answer).
    fn at(folder: &File, name: &str) -> Option<Self> {
        use nix::{fcntl::OFlag, sys::stat::Mode};
        use std::os::{fd::AsFd, unix::fs::MetadataExt};
        let fd = nix::fcntl::openat(
            folder.as_fd(),
            name,
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let handle = File::from(fd);
        let metadata = handle.metadata().ok()?;
        Some(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            _handle: handle,
        })
    }
}

/// Wait until the inotify descriptor has events or `left` passes, then drain them. The
/// events only wake the caller, which reads `result.json` again; a signal ends the wait
/// early in the same way.
#[cfg(target_os = "linux")]
fn wait_for_event(inotify: &nix::sys::inotify::Inotify, left: Duration) -> Result<(), HelperError> {
    use nix::{
        errno::Errno,
        poll::{PollFd, PollFlags, PollTimeout, poll},
    };
    use std::os::fd::AsFd;
    let broken = HelperError::Unavailable("root's release folder cannot be watched");
    // Round up, so a wait under a millisecond does not spin.
    let timeout =
        PollTimeout::try_from(left + Duration::from_millis(1)).unwrap_or(PollTimeout::MAX);
    let mut ready = [PollFd::new(inotify.as_fd(), PollFlags::POLLIN)];
    match poll(&mut ready, timeout) {
        Ok(_) | Err(Errno::EINTR) => {}
        Err(_) => return Err(broken),
    }
    loop {
        match inotify.read_events() {
            Ok(events) if !events.is_empty() => {}
            Ok(_) | Err(Errno::EAGAIN) => return Ok(()),
            Err(_) => return Err(broken),
        }
    }
}
