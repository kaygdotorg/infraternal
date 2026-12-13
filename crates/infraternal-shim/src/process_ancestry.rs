//! A macOS process's parent and its start-up arguments, read from the kernel (#801 L1,
//! #901 review r5 P1-1, #876).
//!
//! `infraternal up` must know whether it runs inside a terminal the infraternal agent relays,
//! also under `sudo`, whose `env_reset` drops the session marker from `up`'s own
//! environment. The caller walks up the process tree and looks for the marker in each
//! ancestor's start-up environment. On Linux it reads `/proc`. macOS has no `/proc`, so this
//! module is the macOS boundary: two kernel calls, each wrapped in a safe function.
//!
//! - [`parent_of`] asks `proc_pidinfo(PROC_PIDTBSDINFO)` for the parent's ID.
//! - [`startup_arguments`] copies the `sysctl(KERN_PROCARGS2)` record: the argument count,
//!   then the executable path, argument and environment strings the process was started
//!   with. Later changes a process makes to its own environment do not show here, which is
//!   what the caller wants: a relayed shell keeps its marker in this record for its whole
//!   life.
//!
//! Who may read what: root reads every process's record. Another account's process answers
//! with an error, as does a process that has ended; the caller decides what that means.
//! The record is parsed by the caller in safe code, so this module holds only the unsafe
//! calls and the size checks around them.
#![allow(unsafe_code)]

use std::io;
use std::mem::MaybeUninit;

/// `pid`'s parent process ID, from `proc_pidinfo(PROC_PIDTBSDINFO)`.
///
/// # Errors
/// `NotFound` when no such process exists, `InvalidInput` for a PID the kernel cannot name,
/// and the kernel's error otherwise (for example `EPERM` for a process the caller may not
/// inspect).
pub fn parent_of(pid: u32) -> io::Result<u32> {
    let pid = kernel_pid(pid)?;
    let mut info = MaybeUninit::<nix::libc::proc_bsdinfo>::zeroed();
    let size =
        i32::try_from(std::mem::size_of::<nix::libc::proc_bsdinfo>()).map_err(io::Error::other)?;
    // SAFETY: the kernel writes at most `size` bytes into this zeroed record and returns
    // how many it wrote; no pointer is kept after the call.
    let written = unsafe {
        nix::libc::proc_pidinfo(
            pid,
            nix::libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written <= 0 {
        let error = io::Error::last_os_error();
        return Err(
            if written == 0 || error.raw_os_error() == Some(nix::libc::ESRCH) {
                io::ErrorKind::NotFound.into()
            } else {
                error
            },
        );
    }
    if written != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the record was zero-initialized and the kernel filled all `size` bytes of it.
    let info = unsafe { info.assume_init() };
    Ok(info.pbi_ppid)
}

/// `pid`'s raw `KERN_PROCARGS2` record: a native-endian 32-bit argument count, then the
/// executable path, NUL padding, the argument strings and the environment strings, each
/// ending in NUL. The caller parses it.
///
/// The buffer is `KERN_ARGMAX` bytes, the most the kernel copies for any process, and is
/// cut to the length the kernel reports.
///
/// # Errors
/// `InvalidInput` for a PID the kernel cannot name, and otherwise the kernel's (`EINVAL` or
/// `EPERM` for a process the caller may not read or that has ended).
pub fn startup_arguments(pid: u32) -> io::Result<Vec<u8>> {
    let pid = kernel_pid(pid)?;
    let mut buffer = vec![0_u8; argument_limit()?];
    let mut length = buffer.len();
    let mut name = [nix::libc::CTL_KERN, nix::libc::KERN_PROCARGS2, pid];
    // SAFETY: `name` holds three integers, as `namelen` says. The kernel writes at most
    // `length` bytes into `buffer`, which is that long, and stores the count it wrote in
    // `length`. Nothing is written back (`newp` is null), and no pointer outlives the call.
    let status = unsafe {
        nix::libc::sysctl(
            name.as_mut_ptr(),
            3,
            buffer.as_mut_ptr().cast(),
            &raw mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if length > buffer.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    buffer.truncate(length);
    Ok(buffer)
}

/// `KERN_ARGMAX`: the largest argument and environment area the kernel keeps for a process,
/// and so the size of the buffer [`startup_arguments`] needs.
fn argument_limit() -> io::Result<usize> {
    let mut limit: nix::libc::c_int = 0;
    let mut length = std::mem::size_of::<nix::libc::c_int>();
    let mut name = [nix::libc::CTL_KERN, nix::libc::KERN_ARGMAX];
    // SAFETY: `name` holds two integers, as `namelen` says. The kernel writes one `c_int`
    // into `limit`, whose size `length` gives, and nothing is written back.
    let status = unsafe {
        nix::libc::sysctl(
            name.as_mut_ptr(),
            2,
            (&raw mut limit).cast(),
            &raw mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if length != std::mem::size_of::<nix::libc::c_int>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    usize::try_from(limit)
        .ok()
        .filter(|&limit| limit > 0)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// The kernel's `pid_t` for `pid`. Zero and values above `i32::MAX` name no single process.
fn kernel_pid(pid: u32) -> io::Result<nix::libc::pid_t> {
    nix::libc::pid_t::try_from(pid)
        .ok()
        .filter(|&pid| pid > 0)
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

/// The ancestry reads against this process and its own parent.
#[cfg(test)]
mod tests {
    use super::*;

    /// This process's parent, as the kernel reports it, matches the standard library's.
    #[test]
    fn the_parent_matches_the_standard_library() {
        assert_eq!(
            parent_of(std::process::id()).unwrap(),
            std::os::unix::process::parent_id()
        );
    }

    /// This process's own record starts with its argument count and holds its environment.
    #[test]
    fn the_own_record_holds_the_environment() {
        let record = startup_arguments(std::process::id()).unwrap();
        let count = i32::from_ne_bytes(record[..4].try_into().unwrap());
        assert_eq!(usize::try_from(count).unwrap(), std::env::args_os().count());
        // The test harness does not change PATH, so the start-up value is the current one.
        if let Ok(path) = std::env::var("PATH") {
            let entry = format!("PATH={path}");
            assert!(
                record
                    .split(|&byte| byte == 0)
                    .any(|item| item == entry.as_bytes())
            );
        }
    }

    /// A PID the kernel cannot name is refused before any call.
    #[test]
    fn pid_zero_is_refused() {
        assert_eq!(
            parent_of(0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            startup_arguments(0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
