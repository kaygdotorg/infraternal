//! Read D236 labels from the foreground process on the session's own PTY.
#![deny(unsafe_code)]

use crate::frame::SessionLabel;
use nix::{
    sys::termios::tcgetsid,
    unistd::{Pid, getsid, tcgetpgrp},
};
use std::{
    fs::File,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Cache a sample for one second, including attempts that find no live process.
/// The report request is the only caller, so quiet PTYs schedule no work.
#[derive(Default)]
pub(crate) struct LabelSampler {
    /// Account home resolved once at PTY startup, before either pump runs.
    /// Empty when startup could not provide it; a folder then keeps its name.
    home: PathBuf,
    /// Last attempted operating-system lookup, even if it failed.
    at: Option<Instant>,
    /// Last report, replaced when the foreground process disappears.
    value: Option<SessionLabel>,
}

impl LabelSampler {
    /// Start with the startup account's home directory.
    pub(crate) fn new(home: PathBuf) -> Self {
        Self {
            home,
            ..Self::default()
        }
    }

    /// The home that startup handed to this sampler.
    #[cfg(all(test, feature = "host-login", target_os = "linux"))]
    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    /// Read the current short labels within the sampling budget.
    pub(crate) fn report(&mut self, master: &File, login_shell: bool) -> Option<&SessionLabel> {
        let now = Instant::now();
        self.refresh(now, |home| read(master, home, login_shell));
        self.value.as_ref()
    }

    /// Account path plus cached label storage for the shared host ledger.
    #[cfg(all(feature = "process-per-user", target_os = "linux"))]
    pub(crate) fn allocated_bytes(&self) -> usize {
        self.home.capacity() + self.value.as_ref().map_or(0, SessionLabel::allocated_bytes)
    }

    /// Throttle before doing any OS work, including a lookup with no result.
    fn refresh(&mut self, now: Instant, lookup: impl FnOnce(&Path) -> Option<SessionLabel>) {
        if self
            .at
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1))
        {
            self.at = Some(now);
            self.value = lookup(&self.home);
        }
    }
}

/// Confirm the process belongs to this PTY's session before and after inspecting it.
fn read(master: &File, home: &Path, login_shell: bool) -> Option<SessionLabel> {
    let session = tcgetsid(master).ok()?;
    let group = tcgetpgrp(master).ok()?;
    if group.as_raw() <= 0 || getsid(Some(group)).ok()? != session {
        return None;
    }

    let label = platform::read(group, login_shell && group == session, home)?;

    (tcgetpgrp(master).ok()? == group && getsid(Some(group)).ok()? == session).then_some(label)
}

/// Report only a final path component, or the conventional home/root label.
fn folder(path: &Path, home: &Path) -> String {
    if path == home {
        return "~".to_owned();
    }
    path.file_name()
        .map_or_else(|| "/".to_owned(), |name| bounded(&name.to_string_lossy()))
}

/// Read only an executable basename. Arguments can contain credentials.
fn program(path: &Path) -> Option<String> {
    Some(bounded(&path.file_name()?.to_string_lossy()))
}

/// Bound UTF-8 without splitting a character. Replace controls before transport.
fn bounded(value: &str) -> String {
    let max = crate::frame::MAX_LABEL_BYTES;
    let mut label = String::with_capacity(value.len().min(max));
    for character in value.chars() {
        let character = if character.is_control() {
            '\u{fffd}'
        } else {
            character
        };
        if label.len() + character.len_utf8() > max {
            break;
        }
        label.push(character);
    }
    label
}

#[cfg(target_os = "linux")]
mod platform {
    //! Read cwd and executable through one open procfs directory, pinned across exit.
    use super::{File, Path, Pid, SessionLabel, folder, program};
    use std::{fs, os::fd::AsRawFd};

    /// Render one process group leader's executable and directory from procfs.
    pub(super) fn read(group: Pid, hide_shell: bool, home: &Path) -> Option<SessionLabel> {
        let directory = File::open(Path::new("/proc").join(group.to_string())).ok()?;
        let process = Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string());
        let cwd = fs::read_link(process.join("cwd")).ok()?;
        let program = if hide_shell {
            None
        } else {
            fs::read_link(process.join("exe"))
                .ok()
                .as_deref()
                .and_then(program)
        };
        Some(SessionLabel {
            program,
            folder: folder(&cwd, home),
        })
    }
}

#[cfg(target_os = "macos")]
mod platform {
    //! Use the libc bindings for Darwin's process-path queries.
    #![allow(unsafe_code)]
    use super::{Path, Pid, SessionLabel, folder, program};
    use nix::libc::{
        PROC_PIDPATHINFO_MAXSIZE, PROC_PIDVNODEPATHINFO, c_char, proc_pidinfo, proc_pidpath,
        proc_vnodepathinfo,
    };
    use std::{
        ffi::OsStr,
        mem::{MaybeUninit, size_of},
        os::unix::ffi::OsStrExt,
    };

    /// Render cwd and executable from kernel-owned paths for this PID.
    pub(super) fn read(group: Pid, hide_shell: bool, home: &Path) -> Option<SessionLabel> {
        let mut cwd = MaybeUninit::<proc_vnodepathinfo>::zeroed();
        let size = i32::try_from(size_of::<proc_vnodepathinfo>()).ok()?;
        // SAFETY: The live output buffer has precisely the size and alignment of
        // the layout required by PROC_PIDVNODEPATHINFO. The call keeps no pointer.
        let written = unsafe {
            proc_pidinfo(
                group.as_raw(),
                PROC_PIDVNODEPATHINFO,
                0,
                cwd.as_mut_ptr().cast(),
                size,
            )
        };
        if written != size {
            return None;
        }
        // SAFETY: The whole struct consists of integers and byte arrays and was
        // zero-initialized before the kernel filled it.
        let cwd = unsafe { cwd.assume_init() };
        let path = cwd.pvi_cdir.vip_path.as_flattened();
        if path[0] == 0 {
            return None;
        }
        let program = if hide_shell { None } else { executable(group) };
        Some(SessionLabel {
            program,
            folder: folder(Path::new(path_bytes(path)), home),
        })
    }

    /// Return the basename of a foreground binary without opening its arguments.
    fn executable(group: Pid) -> Option<String> {
        let mut path = [0 as c_char; PROC_PIDPATHINFO_MAXSIZE as usize];
        let size = u32::try_from(path.len()).ok()?;
        // SAFETY: The writable byte array is exactly the size passed to libproc
        // and remains live until it returns.
        let written = unsafe { proc_pidpath(group.as_raw(), path.as_mut_ptr().cast(), size) };
        (written > 0)
            .then(|| program(Path::new(path_bytes(&path))))
            .flatten()
    }

    /// Read the bytes up to the first NUL, preserving non-UTF-8 file names.
    fn path_bytes(value: &[c_char]) -> &OsStr {
        let len = value
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(value.len());
        // SAFETY: c_char and u8 have the same size and alignment. The byte view
        // remains within the borrowed array and does not outlive it.
        OsStr::from_bytes(unsafe { std::slice::from_raw_parts(value.as_ptr().cast(), len) })
    }
}

#[cfg(test)]
mod tests {
    //! Check user-facing path components and the failed lookup rate limit.
    use super::*;

    /// Reports disclose no ancestor path and carry valid UTF-8 without controls.
    #[test]
    fn short_labels_use_home_executable_and_safe_utf8() {
        let home = Path::new("/home/account");
        assert_eq!(folder(home, home), "~");
        // An unknown home costs only the short form.
        assert_eq!(folder(home, Path::new("")), "account");
        assert_eq!(folder(Path::new("/"), home), "/");
        assert_eq!(folder(Path::new("/private/project"), home), "project");
        assert_eq!(program(Path::new("/private/bin/tool")), Some("tool".into()));
        assert_eq!(bounded("line\nbreak"), "line\u{fffd}break");
        assert!(bounded(&"あ".repeat(100)).len() <= crate::frame::MAX_LABEL_BYTES);
    }

    /// A second request uses the cache even if the most recent lookup failed.
    #[test]
    fn status_label_budget_includes_failed_attempts() {
        let mut sampler = LabelSampler::default();
        let start = Instant::now();
        sampler.refresh(start, |_| None);
        sampler.refresh(start + Duration::from_millis(999), |_| {
            panic!("looked up too soon")
        });
        sampler.refresh(start + Duration::from_secs(1), |_| {
            Some(SessionLabel {
                program: None,
                folder: "/".into(),
            })
        });
        assert_eq!(sampler.value.unwrap().folder, "/");
    }
}
