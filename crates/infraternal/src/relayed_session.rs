//! Whether this process runs inside a terminal the infraternal agent relays (#801 L1, join
//! link contract §4).
//!
//! A join link carries the secret `s`, and the server relays every byte of an infraternal
//! terminal session. So `up` must never print a link into one. Every relayed shell gets the
//! session marker `INFRATERNAL_SESSION` from the shim. Reading only this process's own
//! environment is not enough, though. The documented `sudo infraternal up <address>` runs
//! `up` under sudo's `env_reset`, which drops the marker, while the controlling terminal (or
//! the pty sudo puts in front of it) still reaches the relayed session (#901 review r5
//! P1-1).
//!
//! [`session_is_relayed`] therefore also walks this process's ancestors and reads each one's
//! start-up environment (`/proc/<pid>/environ`). The shell the shim started keeps the marker
//! there for its whole life, whatever its children scrub. sudo's own processes sit between
//! that shell and `up`, but the walk passes through them.
//!
//! Who can read what, and the one place this fails open:
//!
//! - A root caller (the `sudo` case this module exists for) holds `CAP_SYS_PTRACE` and reads
//!   every ancestor's environment, so for it no ancestor is ever skipped.
//! - An ordinary account reads its own processes, and the relayed shell runs as that
//!   account, so the walk reaches it. Only for such a caller can an ancestor be unreadable
//!   (another account's process, such as `sshd`). That ancestor is skipped, not treated as
//!   relayed, so a plain SSH login still joins.
//!
//! What this does not catch, all by the person's own deliberate choice; the link page says
//! to run `up` over SSH or at the console:
//!
//! - a terminal multiplexer started outside a relayed session and attached to from inside
//!   one. The pane's shell descends from the multiplexer's server, and the pane's pty master
//!   is the multiplexer's too, so no process-side check can tie it to the relayed session;
//! - a relayed shell replaced in place by one with a scrubbed environment
//!   (`exec env -i sh`), or `up` started from a daemon that left the shell's process tree.

use std::ffi::OsStr;

/// The session marker the shim sets in every relayed shell.
pub(crate) const MARKER: &str = "INFRATERNAL_SESSION";

/// The most ancestors the walk reads: far more than any real login chain, and a bound on a
/// loop over a process table that may change while it runs.
#[cfg(target_os = "linux")]
const MAX_ANCESTORS: usize = 64;

/// Whether `value` is a set session marker: present and not empty, as the shim sets it.
fn marks(value: Option<&OsStr>) -> bool {
    value.is_some_and(|value| !value.is_empty())
}

/// Whether this process runs in a relayed terminal: its own environment carries the session
/// marker, or (on Linux) any ancestor's start-up environment does.
pub(crate) fn session_is_relayed() -> bool {
    if marks(std::env::var_os(MARKER).as_deref()) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        linux::ancestor_is_relayed(std::process::id())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{MARKER, MAX_ANCESTORS};

    /// Walk up from `pid`'s parent to the first process the walk cannot read or to pid 1, and
    /// say whether any ancestor's start-up environment carries the marker.
    pub(super) fn ancestor_is_relayed(pid: u32) -> bool {
        let mut current = pid;
        for _ in 0..MAX_ANCESTORS {
            let Some(parent) = parent_of(current) else {
                return false;
            };
            if parent <= 1 {
                return false;
            }
            if environ_marks(parent) {
                return true;
            }
            current = parent;
        }
        false
    }

    /// `pid`'s parent from `/proc/<pid>/stat`, or `None` when the process is gone. The
    /// command name in field 2 may hold spaces and parentheses, so the fields are read after
    /// the last `)`: state, then the parent's ID.
    pub(super) fn parent_of(pid: u32) -> Option<u32> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        let close = stat.iter().rposition(|&byte| byte == b')')?;
        let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
        rest.split_ascii_whitespace().nth(1)?.parse().ok()
    }

    /// Whether `pid`'s start-up environment holds a non-empty marker. An unreadable
    /// environment (another account's process, or one that just ended) does not mark.
    fn environ_marks(pid: u32) -> bool {
        let Ok(environ) = std::fs::read(format!("/proc/{pid}/environ")) else {
            return false;
        };
        let prefix = format!("{MARKER}=");
        environ.split(|&byte| byte == 0).any(|entry| {
            entry
                .strip_prefix(prefix.as_bytes())
                .is_some_and(|value| !value.is_empty())
        })
    }
}

#[cfg(test)]
#[path = "relayed_session_tests.rs"]
mod tests;
