//! Audited Linux and macOS PTY, process and filesystem boundary; all unsafe code is confined here [13][40].
//!
//! On macOS the PTY child only becomes the session leader here; its privilege
//! drop and D335 placement happen after exec in `session_shell` (#328).
#![allow(unsafe_code)]
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    pty::{Winsize, openpty},
    sys::signal::{Signal, killpg},
    unistd::{self, ForkResult, Uid, User},
};
#[cfg(any(target_os = "linux", test))]
use std::ffi::CString;
use std::{
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd},
        unix::process::CommandExt,
    },
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU8, Ordering},
};
#[cfg(target_os = "linux")]
use std::{os::unix::ffi::OsStrExt as _, path::Path, sync::atomic::AtomicI32};

// Broad TERM compatibility, true colour and the cooperative startup marker [D315].
const TERMINAL_ENVIRONMENT: [(&str, &str); 3] = [
    ("TERM", "xterm-256color"),
    ("COLORTERM", "truecolor"),
    ("INFRATERNAL_SESSION", "1"),
];

#[cfg(feature = "host-login")]
pub(super) fn inherit_login_process(
    command: &mut Command,
    process: &File,
) -> io::Result<std::path::PathBuf> {
    if !process.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "login process pin is not a directory",
        ));
    }
    let descriptor = inherit_descriptor(command, process)?;
    Ok(std::path::PathBuf::from(format!(
        "/proc/self/fd/{descriptor}"
    )))
}

/// Let `command`'s child inherit `file` at the returned descriptor number (at least 8, so it can never
/// shadow the standard handles or Command's private exec-error pipe). The parent's copy stays close-on-exec.
#[cfg(any(feature = "host-login", target_os = "linux", target_os = "macos"))]
pub(crate) fn inherit_descriptor(
    command: &mut Command,
    file: &dyn std::os::fd::AsFd,
) -> io::Result<i32> {
    // A borrowed descriptor keeps one audited implementation for both files
    // and Unix streams, without a separate generic copy of the spawn callback.
    let descriptor = fcntl(file.as_fd(), FcntlArg::F_DUPFD_CLOEXEC(8)).map_err(errno)?;
    // SAFETY: this fresh descriptor has one owner, captured until spawn ends.
    let source = unsafe { File::from_raw_fd(descriptor) };
    // SAFETY: only an async-signal-safe descriptor syscall runs before exec.
    // Keep the occupied slot: a fixed destination could overwrite Command's
    // private exec-error pipe. The parent copy always retains CLOEXEC.
    unsafe {
        command.pre_exec(move || {
            if nix::libc::fcntl(source.as_raw_fd(), nix::libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(descriptor)
}

/// Keep the launch lifeline for this process's whole life, and out of every program it starts.
/// Fails closed: the descriptor must be an open pipe, because a shim without its lifeline would
/// let the agent mistake a live terminal for a dead one.
pub(crate) fn hold_lifeline(descriptor: i32) -> io::Result<()> {
    if descriptor < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lifeline descriptor is a standard handle",
        ));
    }
    // SAFETY: fstat only reads the kernel's record of an integer; a closed or invalid
    // descriptor is an error, and the zeroed buffer is written entirely on success.
    let mut status: nix::libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { nix::libc::fstat(descriptor, &raw mut status) } == -1 {
        return Err(io::Error::last_os_error());
    }
    if status.st_mode & nix::libc::S_IFMT != nix::libc::S_IFIFO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lifeline descriptor is not a pipe",
        ));
    }
    // SAFETY: F_SETFD with an integer flag on a descriptor just checked as open.
    if unsafe { nix::libc::fcntl(descriptor, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Duplicate a checked inherited descriptor and keep the original out of child execs.
#[cfg(any(feature = "host-login", target_os = "macos"))]
pub(crate) fn duplicate_inherited_descriptor(descriptor: i32) -> io::Result<File> {
    if descriptor < 8 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: fcntl validates the integer without borrowing an invalid raw fd.
    // Only the fresh returned descriptor is owned. The input remains borrowed
    // for this process's lifetime and is excluded from every descendant exec.
    let duplicated = unsafe { nix::libc::fcntl(descriptor, nix::libc::F_DUPFD_CLOEXEC, 8) };
    if duplicated == -1 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(duplicated) };
    let flags = unsafe { nix::libc::fcntl(descriptor, nix::libc::F_GETFD) };
    if flags == -1
        || unsafe {
            nix::libc::fcntl(
                descriptor,
                nix::libc::F_SETFD,
                flags | nix::libc::FD_CLOEXEC,
            )
        } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(feature = "host-login")]
pub(crate) fn validate_master(master: &File) -> io::Result<()> {
    let mut number = 0_u32;
    // SAFETY: TIOCGPTN writes exactly one u32. It accepts PTY masters only,
    // preventing a socket, file or slave from being adopted as the output path.
    if unsafe { nix::libc::ioctl(master.as_raw_fd(), nix::libc::TIOCGPTN, &raw mut number) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(feature = "host-login")]
pub(super) fn protect_login_process() -> io::Result<()> {
    protect_login_process_at(std::path::Path::new("/proc/self/fd/5"))
}

#[cfg(feature = "host-login")]
pub(super) fn protect_login_process_at(path: &std::path::Path) -> io::Result<()> {
    let Some(descriptor) = crate::login_ready::inherited_pin_descriptor(path)? else {
        // External pins are held by their controller, not inherited here.
        return Ok(());
    };
    // SAFETY: fcntl changes descriptor policy only and takes no pointers. The
    // synchronous hidden CLI owns this inherited pin. A proxy duplicates
    // its own pin before exec; unrelated future children never inherit it.
    let flags = unsafe { nix::libc::fcntl(descriptor, nix::libc::F_GETFD) };
    if flags == -1
        || unsafe {
            nix::libc::fcntl(
                descriptor,
                nix::libc::F_SETFD,
                flags | nix::libc::FD_CLOEXEC,
            )
        } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The applied size and whether one matching output batch may pass before the last check.
#[derive(Clone, Copy)]
pub(crate) struct ResizeCheck {
    /// The requested terminal size, including pixels.
    size: Winsize,
    /// An earlier batch may contain queued bytes or echo from before the stale write.
    check_again_on_match: bool,
}

/// Own the terminal master and its supervised child for one interactive session.
pub struct Pty {
    pub master: File,
    pub child: crate::child::OwnedChild,
    /// Program metadata belongs to the PTY even while no viewer is attached.
    pub(crate) program_status: crate::status_scanner::StatusScanner,
    /// The shared sampling budget for all readers of this PTY's live labels.
    pub(crate) session_label: crate::process_label::LabelSampler,
    /// At most one fixed capability reply, tied to the foreground group.
    pub(crate) capability_reply: Option<nix::unistd::Pid>,
    /// The latest applied size to verify when the next PTY output arrives.
    pub(crate) resize_check: Option<ResizeCheck>,
}

/// Publish a staged directory without replacing even an empty destination.
///
/// Call the kernel directly: nix's wrapper is GNU-only, and the bundled musl
/// library lacks a renameat2 symbol. Ordinary rename would silently replace a
/// concurrently created path.
#[cfg(all(feature = "session-image", target_os = "linux"))]
pub(crate) fn publish_install_directory(staging: &Path, destination: &Path) -> io::Result<()> {
    let staging = CString::new(staging.as_os_str().as_bytes())?;
    let destination = CString::new(destination.as_os_str().as_bytes())?;
    // SAFETY: both owned C strings remain live and terminated for this synchronous
    // call. The kernel retains no pointers and enforces exclusive publication.
    let result = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_renameat2,
            nix::libc::AT_FDCWD,
            staging.as_ptr(),
            nix::libc::AT_FDCWD,
            destination.as_ptr(),
            nix::libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Replacing a startup file must not silently discard ACLs or other security metadata.
#[cfg(target_os = "linux")]
pub(crate) fn file_has_attributes(file: &File) -> io::Result<bool> {
    // SAFETY: a null buffer and zero size query only the required list length;
    // the borrowed descriptor remains open and the kernel retains no pointer.
    let length = unsafe { nix::libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
    if length >= 0 {
        return Ok(length != 0);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(nix::libc::ENOTSUP) {
        Ok(false)
    } else {
        Err(error)
    }
}
/// Refuse debugger attach to this shim for its lifetime (the Darwin
/// counterpart of Linux non-dumpability for ptrace). Core files are already
/// refused by the hard `RLIMIT_CORE` of 0 that every infraternal process sets
/// first. The flag is not inherited by the PTY child it forks.
#[cfg(target_os = "macos")]
pub(crate) fn deny_debugger() -> io::Result<()> {
    /// `<sys/ptrace.h>`: the request that denies all future debugger attach.
    const PT_DENY_ATTACH: nix::libc::c_int = 31;
    // SAFETY: PT_DENY_ATTACH takes no pid, address or data; scalar arguments only.
    if unsafe { nix::libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A live process's start time in microseconds since the epoch, from
/// `proc_pidinfo(PROC_PIDTBSDINFO)`: the macOS counterpart of the Linux
/// `/proc/<pid>/stat` birth tick that ties a PID to one process lifetime.
/// `Ok(None)` for a zombie; `NotFound` when no such process exists.
#[cfg(target_os = "macos")]
pub(crate) fn process_start(pid: u32) -> io::Result<Option<u64>> {
    /// `<sys/proc.h>` `SZOMB`: the process has exited and waits to be reaped.
    const ZOMBIE: u32 = 5;
    let pid = i32::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if pid <= 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut info = MaybeUninit::<nix::libc::proc_bsdinfo>::zeroed();
    let size =
        i32::try_from(std::mem::size_of::<nix::libc::proc_bsdinfo>()).map_err(io::Error::other)?;
    // SAFETY: the kernel writes at most `size` bytes into this zeroed record
    // and reports how many it wrote; no pointer is retained after the call.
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
            if error.raw_os_error() == Some(nix::libc::ESRCH) || written == 0 {
                io::ErrorKind::NotFound.into()
            } else {
                error
            },
        );
    }
    if written != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the record was zero-initialized and the kernel filled all of it.
    let info = unsafe { info.assume_init() };
    if info.pbi_status == ZOMBIE {
        return Ok(None);
    }
    info.pbi_start_tvsec
        .checked_mul(1_000_000)
        .and_then(|micros| micros.checked_add(info.pbi_start_tvusec))
        .map(Some)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn errno(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

/// Keep sparse shim mappings out of khugepaged while retaining the caller's
/// policy for the user's shell. This runs during single-threaded shim startup.
// macOS has no transparent huge pages; the shared signature stays fallible.
#[cfg_attr(target_os = "macos", allow(clippy::unnecessary_wraps))]
pub(crate) fn disable_shim_thp() -> io::Result<Option<nix::libc::c_int>> {
    #[cfg(target_os = "linux")]
    {
        // The policy the shell gets is the one this process was started with.
        // When startup recorded it (`record_launcher_thp`), use that record:
        // something in this process may have turned THP off since (#522).
        let inherited = match launcher_thp() {
            Some(recorded) => recorded,
            None => read_thp_disabled()?,
        };
        set_thp_disabled(1)?;
        Ok(Some(inherited))
    }
    #[cfg(not(target_os = "linux"))]
    Ok(None)
}

#[cfg(target_os = "linux")]
/// Set this process's transparent-huge-page policy to a value
/// `PR_GET_THP_DISABLE` reported: bit 0 turns THP off, bit 1 keeps the
/// kernel's "except where advised" mode. Async-signal-safe, so it also serves
/// as a pre-exec hook in a forked child.
fn set_thp_disabled(disabled: nix::libc::c_int) -> io::Result<()> {
    // SAFETY: scalar-only process policy syscall, also safe in the post-fork
    // child; no allocation, locks or pointers are involved.
    // GET also reports bit 1 for the kernel's except-advised mode. SET takes
    // that bit in arg3, so preserve it when restoring an inherited policy.
    if unsafe {
        nix::libc::prctl(
            nix::libc::PR_SET_THP_DISABLE,
            disabled & 1,
            disabled & 2,
            0,
            0,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read this process's `PR_GET_THP_DISABLE` value: `0` when transparent huge
/// pages may be used, bit 0 set when they are turned off, and bit 1 set for the
/// kernel's "except where advised" mode.
#[cfg(target_os = "linux")]
fn read_thp_disabled() -> io::Result<nix::libc::c_int> {
    // SAFETY: scalar-only process policy query; no pointers are involved.
    let disabled = unsafe { nix::libc::prctl(nix::libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) };
    if disabled == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(disabled)
}

/// The transparent-huge-page (THP) policy this process was started with, as
/// `PR_GET_THP_DISABLE` reported it in [`record_launcher_thp`] (#522). `-1`
/// until recorded.
///
/// Product processes may turn THP off for themselves later: the mesh engine
/// does it for the whole infraternal agent when `GotaTun` starts. The kernel
/// keeps that flag across `fork` and `execve`, so this record is what lets
/// the programs a product process starts run with the policy they would have
/// had without infraternal.
#[cfg(target_os = "linux")]
static LAUNCHER_THP: AtomicI32 = AtomicI32::new(-1);

/// Remember the transparent-huge-page policy this process was started with,
/// so the programs it starts get it back (#522). Returns the recorded value.
///
/// Call first thing in `main`, before anything can turn THP off. Only the
/// first call records: a process that re-enters its startup (for example
/// after a refused in-place restart) keeps the original launcher's policy,
/// not the one it set for itself meanwhile.
/// # Errors
/// Returns the kernel's refusal; kernels before 3.15 have no such flag, and
/// then nothing is recorded and children inherit as before.
#[cfg(target_os = "linux")]
pub(crate) fn record_launcher_thp() -> io::Result<nix::libc::c_int> {
    let current = read_thp_disabled()?;
    Ok(
        match LAUNCHER_THP.compare_exchange(-1, current, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => current,
            Err(recorded) => recorded,
        },
    )
}

/// Turn transparent huge pages (THP) off for this whole process, after
/// recording the policy it was started with (#522). Returns the recorded
/// launcher policy.
///
/// Static builds use mimalloc as the global allocator. On a THP=`always` host
/// the kernel backs its arenas with 2 MiB pages, which multiplies an idle
/// shim's memory by about five for no speed gain, so `main` calls this first,
/// before the runtime allocates much or starts threads.
///
/// Invariant: the record is taken *before* the opt-out, so
/// [`prepare_child`], [`disable_shim_thp`] and [`with_launcher_thp`] still hand
/// people's shells and a restarted image the launcher's policy, not ours.
/// # Errors
/// Returns the kernel's refusal; kernels before 3.15 have no such flag, and
/// then nothing is changed.
#[cfg(target_os = "linux")]
pub(crate) fn disable_process_thp() -> io::Result<nix::libc::c_int> {
    let launcher = record_launcher_thp()?;
    set_thp_disabled(1)?;
    Ok(launcher)
}

/// The launcher's policy recorded by [`record_launcher_thp`], if it ran.
#[cfg(target_os = "linux")]
fn launcher_thp() -> Option<nix::libc::c_int> {
    let recorded = LAUNCHER_THP.load(Ordering::Relaxed);
    (recorded >= 0).then_some(recorded)
}

/// Run `exec`, which replaces this process's image, with the launcher's
/// transparent-huge-page policy in place, so the new image records the
/// original policy rather than an opt-out this process took (#522). If `exec`
/// returns (the kernel refused the new image), this process's own policy is
/// put back before returning its result. Without a record, `exec` just runs.
///
/// Errors while switching the policy are ignored: the new image then starts
/// with this process's current policy, which is the behaviour without a record.
#[cfg(target_os = "linux")]
pub(crate) fn with_launcher_thp<T>(exec: impl FnOnce() -> T) -> T {
    // The restart's new image also records the original open-file limit (#562).
    super::open_files::with_launcher_limit(|| with_launcher_policy(exec))
}

/// The THP half of [`with_launcher_thp`].
#[cfg(target_os = "linux")]
fn with_launcher_policy<T>(exec: impl FnOnce() -> T) -> T {
    let Some(launcher) = launcher_thp() else {
        return exec();
    };
    let own = read_thp_disabled().ok();
    let _ = set_thp_disabled(launcher);
    let result = exec();
    if let Some(own) = own {
        let _ = set_thp_disabled(own);
    }
    result
}

/// `PR_SET_THP_DISABLE` survives fork/exec. Undo only the shim's opt-out so
/// shells and their programs retain the launcher's policy after exec.
#[cfg(target_os = "linux")]
fn restore_child_thp(inherited: Option<nix::libc::c_int>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(disabled) = inherited {
        set_thp_disabled(disabled)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = inherited;
    Ok(())
}

/// Establish waitable child ownership for the shared host before its first PTY.
/// The caller has validated single-threaded startup and blocked SIGCHLD. A
/// blocked ignored disposition (or `SA_NOCLDWAIT`) still lets the kernel discard
/// exit status; replacing the entire action removes both auto-reaping forms.
#[cfg(feature = "process-per-user")]
pub(crate) fn reset_host_child_notifications() -> io::Result<()> {
    let action = nix::sys::signal::SigAction::new(
        nix::sys::signal::SigHandler::SigDfl,
        nix::sys::signal::SaFlags::empty(),
        nix::sys::signal::SigSet::empty(),
    );
    // SAFETY: no user handler is installed; the caller has one thread, blocks
    // SIGCHLD, and has not created children. sigaction copies the valid action.
    unsafe { nix::sys::signal::sigaction(Signal::SIGCHLD, &action) }
        .map(|_| ())
        .map_err(errno)
}

/// Read the same kernel monotonic clock used by numeric scheduler receipts.
#[cfg(feature = "host-diagnostics")]
pub(crate) fn monotonic_ns() -> io::Result<u64> {
    let mut stamp = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the kernel synchronously fills this valid timespec. CLOCK_MONOTONIC
    // needs no process authority and retains no pointer after the call.
    if unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &raw mut stamp) } == -1 {
        return Err(io::Error::last_os_error());
    }
    u64::try_from(stamp.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .and_then(|ns| ns.checked_add(u64::try_from(stamp.tv_nsec).ok()?))
        .ok_or_else(|| io::Error::other("monotonic clock overflow"))
}

/// Classify already-ready PTY output without consuming or reordering bytes.
/// The shared reactor uses this hint to read short interactive replies before
/// bulk output. Read readiness remains authoritative if the hint changes.
#[cfg(feature = "process-per-user")]
pub(crate) fn available_output(master: &File) -> io::Result<usize> {
    let mut count: nix::libc::c_int = 0;
    // SAFETY: FIONREAD synchronously writes one c_int through this valid
    // pointer. The borrowed PTY master stays open throughout the ioctl.
    let result =
        unsafe { nix::libc::ioctl(master.as_raw_fd(), nix::libc::FIONREAD, &raw mut count) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(count).map_err(|_| io::Error::other("negative PTY readable byte count"))
}

#[cfg(all(test, feature = "process-per-user"))]
mod output_readiness_tests {
    //! Readable-byte classification borrows a real PTY without consuming data.
    use super::*;
    use nix::poll::{PollFd, PollFlags, poll};
    use std::{io::Read, os::fd::AsFd};

    #[test]
    fn readable_byte_hint_preserves_the_complete_output_stream() {
        let terminal = openpty(None, None).unwrap();
        let mut master = File::from(terminal.master);
        assert_eq!(available_output(&master).unwrap(), 0);
        unistd::write(&terminal.slave, b"short-reply").unwrap();
        assert_eq!(
            poll(
                &mut [PollFd::new(master.as_fd(), PollFlags::POLLIN)],
                5000_u16
            )
            .unwrap(),
            1
        );
        assert_eq!(available_output(&master).unwrap(), 11);
        assert_eq!(available_output(&master).unwrap(), 11);
        let mut bytes = [0; 11];
        master.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"short-reply");
        assert_eq!(available_output(&master).unwrap(), 0);
    }
}

#[cfg(feature = "host-login")]
pub(crate) fn announce_login() -> io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let record = crate::login_ready::encode(unistd::getpid().as_raw(), Uid::effective().as_raw())?;
    let process = File::open("/proc/self")?;
    let descriptors = [process.as_raw_fd()];
    if sendmsg::<()>(
        io::stdout().as_raw_fd(),
        &[std::io::IoSlice::new(&record)],
        &[ControlMessage::ScmRights(&descriptors)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map_err(errno)?
        != record.len()
    {
        return Err(io::ErrorKind::WriteZero.into());
    }
    // Only this startup record uses stdout. Release the inherited socket while
    // keeping a valid standard slot, so later sockets cannot alias stdout.
    let null = File::options().write(true).open("/dev/null")?;
    unistd::dup2_stdout(&null).map_err(errno)
}
/// Receive the original process inode, never reopening a numeric PID after announcement.
#[cfg(feature = "host-login")]
pub(crate) fn receive_login_ready(
    peer: &impl AsRawFd,
) -> io::Result<(crate::login_ready::Ready, File)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    let mut bytes = [0; crate::login_ready::LENGTH];
    let mut ancillary = nix::cmsg_space!([i32; 253]);
    let mut files = Vec::new();
    let (length, truncated) = {
        let mut buffers = [std::io::IoSliceMut::new(&mut bytes)];
        let received = recvmsg::<()>(
            peer.as_raw_fd(),
            &mut buffers,
            Some(&mut ancillary),
            MsgFlags::MSG_CMSG_CLOEXEC | MsgFlags::MSG_DONTWAIT,
        )
        .map_err(errno)?;
        for message in received.cmsgs().map_err(errno)? {
            if let ControlMessageOwned::ScmRights(descriptors) = message {
                for fd in descriptors {
                    // SAFETY: the kernel creates fresh SCM_RIGHTS descriptors; each is
                    // owned once and closed even when validation below rejects the frame.
                    files.push(unsafe { File::from_raw_fd(fd) });
                }
            }
        }
        (
            received.bytes,
            received
                .flags
                .intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC),
        )
    };
    if length == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if truncated || files.len() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let record = crate::login_ready::decode(&bytes[..length])?;
    let process = files.pop().ok_or(io::ErrorKind::InvalidData)?;
    if !process.metadata()?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((record, process))
}
// Account ownership, restrictive mode and descriptor policy are shared by
// local startup and pre-exec login transfer; no second PTY implementation.
pub(crate) fn open_terminal(user: &User, cols: u16, rows: u16) -> io::Result<(File, File)> {
    if !Uid::effective().is_root() && Uid::effective() != user.uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "rootless shim cannot change user",
        ));
    }
    let terminal = openpty(
        Some(&Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }),
        None,
    )
    .map_err(errno)?;
    // Explicit CLOEXEC prevents the login shell inheriting a master that
    // would keep its own PTY alive, including when descriptor 0 is closed.
    fcntl(
        &terminal.master,
        FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
    )
    .map_err(errno)?;
    fcntl(
        &terminal.slave,
        FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
    )
    .map_err(errno)?;
    let slave = File::from(terminal.slave);
    // A rootful openpty creates a root-owned slave. Give the target user
    // its own terminal while denying other users direct device writes.
    if Uid::effective().is_root() {
        unistd::fchown(&slave, Some(user.uid), Some(user.gid)).map_err(errno)?;
    }
    nix::sys::stat::fchmod(&slave, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .map_err(errno)?;
    let master = File::from(terminal.master);
    fcntl(&master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(errno)?;
    Ok((master, slave))
}

impl Pty {
    #[cfg(test)]
    pub fn spawn(uid: u32, cols: u16, rows: u16) -> io::Result<Self> {
        Self::spawn_with_login(uid, cols, rows, &[0; 16], None, None, None, None)
    }
    pub fn spawn_with_login(
        uid: u32,
        cols: u16,
        rows: u16,
        session: &[u8; 16],
        login: Option<&std::path::Path>,
        login_worker_pid: Option<i32>,
        login_worker_parent: Option<i32>,
        login_worker_proc: Option<&std::path::Path>,
    ) -> io::Result<Self> {
        Self::spawn_login_configured(
            uid,
            cols,
            rows,
            session,
            login,
            login_worker_pid,
            login_worker_parent,
            login_worker_proc,
            false,
        )
    }
    pub fn spawn_with_readiness(
        uid: u32,
        cols: u16,
        rows: u16,
        readiness: bool,
        child_thp: Option<nix::libc::c_int>,
    ) -> io::Result<Self> {
        Self::spawn_with_command(uid, cols, rows, readiness, &[], child_thp)
    }
    /// Start `program` (or the login shell when it is empty) on a new PTY for account `uid`.
    ///
    /// Every fallible step runs before the child is spawned, so an error means no child ran.
    pub fn spawn_with_command(
        uid: u32,
        cols: u16,
        rows: u16,
        readiness: bool,
        program: &[std::ffi::OsString],
        child_thp: Option<nix::libc::c_int>,
    ) -> io::Result<Self> {
        let user = User::from_uid(Uid::from_raw(uid))
            .map_err(errno)?
            .ok_or_else(|| io::Error::other("target uid has no login account"))?;
        if !Uid::effective().is_root() && Uid::effective() != user.uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rootless shim cannot change user",
            ));
        }
        let terminal = openpty(
            Some(&Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            }),
            None,
        )
        .map_err(errno)?;
        // Explicit CLOEXEC prevents the login shell inheriting a master that
        // would keep its own PTY alive, including when descriptor 0 is closed.
        fcntl(
            &terminal.master,
            FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
        )
        .map_err(errno)?;
        fcntl(
            &terminal.slave,
            FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
        )
        .map_err(errno)?;
        let slave = File::from(terminal.slave);
        // A rootful openpty creates a root-owned slave. Give the target user
        // its own terminal while denying other users direct device writes.
        if Uid::effective().is_root() {
            unistd::fchown(&slave, Some(user.uid), Some(user.gid)).map_err(errno)?;
        }
        nix::sys::stat::fchmod(&slave, nix::sys::stat::Mode::from_bits_truncate(0o600))
            .map_err(errno)?;
        #[cfg(target_os = "macos")]
        let mut command = {
            let _ = child_thp;
            darwin_command(&user, slave, readiness, program)?
        };
        #[cfg(target_os = "linux")]
        let mut command = linux_command(&user, slave, readiness, program, child_thp)?;
        // Every fallible step comes before the spawn. An error from this builder then means no
        // child ever ran, which is what lets the shim seal a failed start as an exit and release
        // the person's attribution. Nothing after the spawn may fail.
        let master = File::from(terminal.master);
        set_master_nonblocking(&master)?;
        let child = spawn_program(&mut command)?;
        Ok(Self {
            master,
            child: crate::child::OwnedChild::Local(child),
            program_status: crate::status_scanner::StatusScanner::default(),
            session_label: crate::process_label::LabelSampler::new(user.dir),
            capability_reply: None,
            resize_check: None,
        })
    }

    /// Open the PTY, then start its shell locally or through the login worker.
    fn spawn_login_configured(
        uid: u32,
        cols: u16,
        rows: u16,
        session: &[u8; 16],
        login: Option<&std::path::Path>,
        login_worker_pid: Option<i32>,
        login_worker_parent: Option<i32>,
        login_worker_proc: Option<&std::path::Path>,
        readiness: bool,
    ) -> io::Result<Self> {
        #[cfg(not(feature = "host-login"))]
        if login.is_some()
            || login_worker_pid.is_some()
            || login_worker_parent.is_some()
            || login_worker_proc.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "host login support was compiled out",
            ));
        }
        let user = User::from_uid(Uid::from_raw(uid))
            .map_err(errno)?
            .ok_or_else(|| io::Error::other("target uid has no login account"))?;
        let (master, slave) = open_terminal(&user, cols, rows)?;
        #[cfg(feature = "host-login")]
        let child = if let Some(endpoint) = login {
            crate::child::OwnedChild::login(crate::login::start(
                endpoint,
                uid,
                session,
                &slave,
                login_worker_pid,
                login_worker_proc,
                login_worker_parent,
            )?)
        } else {
            crate::child::OwnedChild::Local(spawn_shell(&user, slave, session, false, readiness)?)
        };
        #[cfg(not(feature = "host-login"))]
        let child =
            crate::child::OwnedChild::Local(spawn_shell(&user, slave, session, false, readiness)?);
        Ok(Self {
            master,
            child,
            program_status: crate::status_scanner::StatusScanner::default(),
            session_label: crate::process_label::LabelSampler::new(user.dir),
            capability_reply: None,
            resize_check: None,
        })
    }
    /// Set the kernel size and arm a readback on output, with one extra check after a match.
    pub fn resize(&mut self, cols: u16, rows: u16, px_w: u16, px_h: u16) -> io::Result<()> {
        let size = Winsize {
            ws_col: cols,
            ws_row: rows,
            ws_xpixel: px_w,
            ws_ypixel: px_h,
        };
        self.set_window_size(size)?;
        self.resize_check = Some(ResizeCheck {
            size,
            check_again_on_match: true,
        });
        Ok(())
    }

    /// Restore a size the program overwrote while it was preparing its next output.
    /// A matching first batch may precede the stale write. Read the size at
    /// most twice and stop after any corrective write or failed read.
    #[inline]
    pub(crate) fn check_resize_after_output(&mut self) {
        if let Some(check) = self.resize_check {
            self.resize_check = None;
            self.reapply_overwritten_size(check);
        }
    }

    /// Restore a mismatch once, or keep one check armed after an early match.
    #[cold]
    fn reapply_overwritten_size(&mut self, check: ResizeCheck) {
        let Ok(actual) = window_size(self.master.as_fd()) else {
            return;
        };
        let expected = check.size;
        if (
            actual.ws_col,
            actual.ws_row,
            actual.ws_xpixel,
            actual.ws_ypixel,
        ) != (
            expected.ws_col,
            expected.ws_row,
            expected.ws_xpixel,
            expected.ws_ypixel,
        ) {
            let _ = self.set_window_size(expected);
        } else if check.check_again_on_match {
            self.resize_check = Some(ResizeCheck {
                check_again_on_match: false,
                ..check
            });
        }
    }

    /// Set the kernel size without scheduling another check.
    fn set_window_size(&self, size: Winsize) -> io::Result<()> {
        // SAFETY: TIOCSWINSZ reads exactly a valid Winsize; the owned master is
        // live throughout this call, and no pointer is retained by the kernel.
        if unsafe {
            nix::libc::ioctl(
                self.master.as_raw_fd(),
                nix::libc::TIOCSWINSZ,
                &raw const size,
            )
        } == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    // Cleanup can race a retained exit. Validate but never signal a recycled
    // foreground group or close the peer before its ExitAck.
    pub(crate) fn signal_unless_exited(&self, number: u8, exited: bool) -> io::Result<()> {
        if exited {
            allowed_signal(number).map(|_| ())
        } else {
            self.signal(number)
        }
    }
    /// Target the owned shell group even while a job owns the foreground PTY.
    /// Child caches a reaped status. Check it even before output has drained:
    /// a live or unreaped child reserves its PID until this loop can reap it.
    pub(crate) fn close_session(&mut self, exited: bool) -> io::Result<()> {
        if exited || self.child.try_wait()?.is_some() {
            return Ok(());
        }
        let Some(pid) = self.child.local_pid() else {
            // A login worker owns the shell PID; closing its authenticated
            // terminal lease asks that owner to stop and reap the shell.
            return self.child.kill();
        };
        let group = nix::unistd::Pid::from_raw(i32::try_from(pid).map_err(io::Error::other)?);
        killpg(group, Signal::SIGHUP).map_err(errno)
    }
    pub fn signal(&self, number: u8) -> io::Result<()> {
        let signal = allowed_signal(number)?;
        // Job control gives full-screen applications their own foreground group.
        // Send to that group, not merely to the login shell's process group.
        let group = unistd::tcgetpgrp(&self.master).map_err(errno)?;
        killpg(group, signal).map_err(errno)
    }
}
#[cfg(all(test, feature = "host-login"))]
fn inherit_login_ready(command: &mut Command, source: &impl std::os::fd::AsFd) -> io::Result<()> {
    let descriptor = fcntl(source, FcntlArg::F_DUPFD_CLOEXEC(6)).map_err(errno)?;
    // SAFETY: fcntl returns a fresh owned descriptor. Its capture stays live
    // through spawn and closes on exec. Source >=6 cannot alias reserved
    // leg-B fd3 or the destination readiness descriptor 4.
    let ready = unsafe { File::from_raw_fd(descriptor) };
    // SAFETY: dup2 is async-signal-safe and only changes the fresh child's
    // descriptor table. It clears CLOEXEC on reserved readiness descriptor 4.
    unsafe {
        command.pre_exec(move || {
            if nix::libc::dup2(ready.as_raw_fd(), 4) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

// Validate independently of delivery: an already exited PTY must still refuse
// unsupported signals, while a permitted duplicate cannot disturb its ExitAck.
fn allowed_signal(number: u8) -> io::Result<Signal> {
    let signal = Signal::try_from(i32::from(number)).map_err(errno)?;
    if !matches!(
        signal,
        Signal::SIGINT | Signal::SIGTERM | Signal::SIGHUP | Signal::SIGKILL | Signal::SIGWINCH
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "signal is not allowed",
        ));
    }
    Ok(signal)
}
/// Read all four size fields from a live terminal descriptor.
fn window_size(fd: BorrowedFd<'_>) -> io::Result<Winsize> {
    let mut size = Winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes exactly one Winsize through the pointer, which
    // outlives the call; the borrowed descriptor stays open throughout.
    let status = unsafe { nix::libc::ioctl(fd.as_raw_fd(), nix::libc::TIOCGWINSZ, &raw mut size) };
    if status == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(size)
    }
}

/// Columns of the terminal behind standard output; `None` for a pipe, a file or a zero-width reply.
pub fn stdout_columns() -> Option<u16> {
    let size = window_size(io::stdout().as_fd()).ok()?;
    (size.ws_col > 0).then_some(size.ws_col)
}
/// What the interrupt handler writes to standard output before it exits; set once, read in the handler.
static INTERRUPT_NOTICE: std::sync::OnceLock<Box<[u8]>> = std::sync::OnceLock::new();
const OUTPUT_NOT_STARTED: u8 = 0;
const OUTPUT_WRITING: u8 = 1;
const INTERRUPT_DURING_OUTPUT: u8 = 2;
const OUTPUT_FINISHED: u8 = 3;
const INTERRUPTED_BEFORE_OUTPUT: u8 = 4;
/// A signal during the final write is deferred until that complete line has been written.
static FINAL_OUTPUT: AtomicU8 = AtomicU8::new(OUTPUT_NOT_STARTED);

/// Whether a runtime has installed a chaining handler above this one.
fn handler_is_current() -> bool {
    let mut current = MaybeUninit::<nix::libc::sigaction>::uninit();
    // SAFETY: `sigaction` reads the current action into this stack slot and is async-signal-safe.
    if unsafe { nix::libc::sigaction(nix::libc::SIGINT, std::ptr::null(), current.as_mut_ptr()) }
        != 0
    {
        return false;
    }
    // SAFETY: a successful `sigaction` query initialized the action.
    unsafe { current.assume_init().sa_sigaction == on_interrupt as *const () as usize }
}

/// Only lock-free atomics, an async-signal-safe `sigaction` query, `write(2)` and SIGINT reset.
extern "C" fn on_interrupt(_signal: nix::libc::c_int) {
    if !handler_is_current() {
        // A later runtime handler chains this handler before dispatching its own notification.
        return;
    }
    loop {
        let phase = FINAL_OUTPUT.load(Ordering::Relaxed);
        let next = match phase {
            OUTPUT_NOT_STARTED => INTERRUPTED_BEFORE_OUTPUT,
            OUTPUT_WRITING => INTERRUPT_DURING_OUTPUT,
            INTERRUPT_DURING_OUTPUT => return,
            // Unknown state cannot be allowed to write beside a result.
            _ => return_by_sigint(),
        };
        if FINAL_OUTPUT
            .compare_exchange(phase, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            if phase == OUTPUT_NOT_STARTED {
                if let Some(notice) = INTERRUPT_NOTICE.get() {
                    // SAFETY: the boxed slice is live and never freed; the process exits next.
                    unsafe { nix::libc::write(1, notice.as_ptr().cast(), notice.len()) };
                }
                return_by_sigint();
            }
            return;
        }
    }
}

/// Terminate by SIGINT so calling shells stop their scripts.
fn return_by_sigint() -> ! {
    exit_by_signal(nix::sys::signal::Signal::SIGINT);
}

/// Restore a terminating signal's default action, unblock it, and re-raise it.
pub fn exit_by_signal(signal: nix::sys::signal::Signal) -> ! {
    let signal = signal as nix::libc::c_int;
    let fallback = 128 + signal;
    // SAFETY: the signal action and mask are initialized before use. These syscalls are
    // async-signal-safe, so this also works when called by `on_interrupt`.
    unsafe {
        let mut action = MaybeUninit::<nix::libc::sigaction>::zeroed().assume_init();
        if nix::libc::sigemptyset(&raw mut action.sa_mask) != 0 {
            nix::libc::_exit(fallback);
        }
        action.sa_sigaction = nix::libc::SIG_DFL;
        action.sa_flags = 0;
        if nix::libc::sigaction(signal, &raw const action, std::ptr::null_mut()) != 0 {
            nix::libc::_exit(fallback);
        }

        let mut unblocked = MaybeUninit::<nix::libc::sigset_t>::uninit();
        if nix::libc::sigemptyset(unblocked.as_mut_ptr()) != 0
            || nix::libc::sigaddset(unblocked.as_mut_ptr(), signal) != 0
        {
            nix::libc::_exit(fallback);
        }
        let unblocked = unblocked.assume_init();
        if nix::libc::sigprocmask(
            nix::libc::SIG_UNBLOCK,
            &raw const unblocked,
            std::ptr::null_mut(),
        ) != 0
            || nix::libc::raise(signal) != 0
        {
            nix::libc::_exit(fallback);
        }
        // The default action should have ended the process before `raise` returned.
        nix::libc::_exit(fallback);
    }
}

/// Enter the final output write, preventing a second line from entering it.
pub fn begin_final_output() {
    if INTERRUPT_NOTICE.get().is_none() {
        return;
    }
    if FINAL_OUTPUT
        .compare_exchange(
            OUTPUT_NOT_STARTED,
            OUTPUT_WRITING,
            Ordering::Relaxed,
            Ordering::Relaxed,
        )
        .is_err()
    {
        // An earlier interrupt already owns the final result.
        return_by_sigint();
    }
}

/// Finish the final write and honor any interrupt deferred while the line was in progress.
pub fn finish_final_output() {
    if INTERRUPT_NOTICE.get().is_none() {
        return;
    }
    match FINAL_OUTPUT.compare_exchange(
        OUTPUT_WRITING,
        OUTPUT_FINISHED,
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        Ok(_) => {}
        Err(INTERRUPT_DURING_OUTPUT) => {
            // The complete result has been written; stop without appending another line.
            return_by_sigint();
        }
        Err(_) => {
            // SAFETY: an impossible phase cannot be allowed to emit another result.
            return_by_sigint();
        }
    }
}

/// End the process the way an unhandled SIGTERM ends it, after the caller
/// handled one: restore the default action, unblock it on this thread and
/// re-raise. Service managers then record a clean stop by SIGTERM rather than
/// an exit status (#221). Exits with 143 only if the signal cannot end the
/// process, which the default action never allows.
#[cfg(target_os = "linux")]
pub fn terminate_by_default() -> ! {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, raise, sigaction};
    let action = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
    // SAFETY: the default action runs no user code, so replacing any handler
    // (the runtime's signal driver) cannot leave a handler half installed.
    let _ = unsafe { sigaction(Signal::SIGTERM, &action) };
    let mut terminate = SigSet::empty();
    terminate.add(Signal::SIGTERM);
    let _ = terminate.thread_unblock();
    let _ = raise(Signal::SIGTERM);
    std::process::exit(143)
}

/// On SIGINT before final output starts, write the notice and re-raise SIGINT. During the final
/// write, let that complete line finish and then re-raise without appending another one. A later
/// runtime handler may chain this handler first; in that case it returns to the runtime's handler.
/// Only the first call has an effect.
pub fn exit_on_interrupt(notice: Vec<u8>) {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, sigaction};
    let mut inherited = MaybeUninit::<nix::libc::sigaction>::uninit();
    // SAFETY: a null action reads the current disposition without changing it. If the query
    // fails, keep the existing policy because installing a handler could change SIG_IGN.
    if unsafe { nix::libc::sigaction(nix::libc::SIGINT, std::ptr::null(), inherited.as_mut_ptr()) }
        != 0
    {
        return;
    }
    // SAFETY: sigaction initialized the previous disposition after returning success.
    if unsafe { inherited.assume_init() }.sa_sigaction == nix::libc::SIG_IGN {
        return;
    }
    if INTERRUPT_NOTICE.set(notice.into_boxed_slice()).is_err() {
        return;
    }
    let action = SigAction::new(
        SigHandler::Handler(on_interrupt),
        SaFlags::empty(),
        SigSet::empty(),
    );
    // SAFETY: the handler uses lock-free atomics and async-signal-safe syscalls, without locks.
    let _ = unsafe { sigaction(Signal::SIGINT, &action) };
}
/// Detach only before threads or PTYs exist. The original process returns;
/// the grandchild owns the session and redirects inherited standard handles.
pub fn detach() -> io::Result<bool> {
    // SAFETY: called once by the single-threaded CLI before any session is
    // created; children only invoke syscalls before returning to normal code.
    match unsafe { unistd::fork() }.map_err(errno)? {
        ForkResult::Parent { child } => {
            nix::sys::wait::waitpid(child, None).map_err(errno)?;
            Ok(false)
        }
        ForkResult::Child => {
            // Raw fork does not run Command's pre-exec callbacks. Give each
            // detached child the same default policy before normal shim code,
            // without changing the original caller's reload mask [217].
            reset_child_signals()?;
            unistd::setsid().map_err(errno)?;
            // SAFETY: same single-threaded startup boundary as the first fork.
            match unsafe { unistd::fork() }.map_err(errno)? {
                ForkResult::Parent { .. } => std::process::exit(0),
                ForkResult::Child => {
                    reset_child_signals()?;
                    let null = File::options().read(true).write(true).open("/dev/null")?;
                    // Opening /dev/null can claim a closed standard descriptor.
                    // Move its ownership above stderr before dup2, so dropping the
                    // source cannot close any redirected standard handle. Keep
                    // CLOEXEC on this temporary source; dup2 clears it on 0/1/2.
                    let source = fcntl(&null, FcntlArg::F_DUPFD_CLOEXEC(3)).map_err(errno)?;
                    drop(null);
                    // SAFETY: successful F_DUPFD_CLOEXEC creates a fresh fd >= 3
                    // with no other owner. Transfer it exactly once to File.
                    let source_file = unsafe { File::from_raw_fd(source) };
                    unistd::dup2_stdin(&source_file).map_err(errno)?;
                    unistd::dup2_stdout(&source_file).map_err(errno)?;
                    unistd::dup2_stderr(&source_file).map_err(errno)?;
                    Ok(true)
                }
            }
        }
    }
}

/// Reset the child state and allow only standard handles at exec.
/// Register any explicit descriptor handoffs afterwards.
pub(super) fn prepare_helper_child(command: &mut Command) {
    prepare_child(command);
    only_standard_descriptors(command);
}

/// Restore the launcher's signal, open-file and memory policies using
/// async-signal-safe syscalls. PTY launchers add their own descriptor policy.
///
/// On Linux it also gives the child the transparent-huge-page policy this
/// process was started with, when startup recorded one (#522): the infraternal
/// agent runs with THP off once the mesh engine starts, and without this every
/// shim, shell and program started afterwards would silently inherit that.
pub(super) fn prepare_child(command: &mut Command) {
    // SAFETY: no captured state, allocation or locks after fork. The reset uses
    // only sigaction/sigprocmask and stack storage; errors abort this child's exec.
    unsafe {
        command.pre_exec(reset_child_signals);
    }
    // The server and infraternal agent raise their own open-file limit (#562);
    // what they start, shims and through them people's shells, gets the
    // original back. No-op in a process that never raised it.
    // SAFETY: the hook is two rlimit syscalls on stack storage; no allocation or lock.
    unsafe {
        command.pre_exec(super::open_files::restore_in_child);
    }
    #[cfg(target_os = "linux")]
    if let Some(launcher) = launcher_thp() {
        // SAFETY: the hook captures one integer and makes one prctl syscall
        // with integer arguments; it neither allocates nor takes a lock.
        unsafe {
            command.pre_exec(move || set_thp_disabled(launcher));
        }
    }
}

/// Bind the child to its parent before exec; refuse a lost parent without allocating.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_parent_bound_child(command: &mut Command) {
    let owner = unistd::getpid();
    // SAFETY: the child hook runs between fork and exec and only calls prctl/getppid wrappers.
    // Installing the signal before checking the parent closes the fork-to-hook race.
    unsafe {
        command.pre_exec(move || {
            nix::sys::prctl::set_pdeathsig(Signal::SIGTERM).map_err(io::Error::from)?;
            if unistd::getppid() != owner {
                // A boxed custom error could lock the inherited allocator after fork.
                return Err(io::Error::from_raw_os_error(nix::libc::ESRCH));
            }
            Ok(())
        });
    }
}

/// Allocate an owned proxy destination before Command creates its private pipes.
/// Keep the returned file alive until spawn finishes; never choose a free numeric
/// destination that Command could later occupy with its exec-error pipe (#414).
#[cfg(target_os = "linux")]
pub(crate) fn reserve_proxy_descriptor(file: &File, minimum: i32) -> io::Result<File> {
    if minimum < 64 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let descriptor = fcntl(file, FcntlArg::F_DUPFD_CLOEXEC(minimum)).map_err(errno)?;
    // SAFETY: fcntl returned a fresh descriptor. This File is its sole owner;
    // CLOEXEC keeps it private in the parent until the child mapping clears it.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

/// Keep the proxy's rootful credential drop inside the audited child boundary [#281].
// Linux only, like its public wrapper: on macOS the proxy child is refused
// before this boundary (lib.rs), and Darwin has no nix `setgroups`.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_proxy_child(
    command: &mut Command,
    working_directory: &File,
    descriptors: &[(i32, i32)],
    identity: Option<(u32, u32)>,
    cgroup_procs: Option<&File>,
) -> io::Result<()> {
    let working_directory = working_directory.as_raw_fd();
    let cgroup_procs = cgroup_procs.map(AsRawFd::as_raw_fd);
    let mut descriptors = descriptors.to_vec();
    if descriptors
        .iter()
        .any(|(source, target)| *source < 3 || *target < 64)
        || cgroup_procs.is_some_and(|procs| procs < 3)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "proxy child descriptor mapping is outside policy",
        ));
    }
    let temporary_floor = descriptors
        .iter()
        .map(|(_, target)| *target)
        .max()
        .unwrap_or(63)
        .checked_add(1)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy descriptor target overflows",
            )
        })?;
    #[cfg(target_os = "linux")]
    let owner = unistd::getpid();
    prepare_helper_child(command);
    prepare_parent_bound_child(command);
    // SAFETY: the child policy resets signals and marks all unrelated
    // descriptors close-on-exec before this hook admits the mapped set.
    // This hook only joins the pre-opened cgroup, remaps pre-opened descriptors,
    // enters the pinned working directory, drops credentials and re-arms the
    // parent-death signal before exec. Every call is a plain syscall on stack data.
    unsafe {
        command.pre_exec(move || {
            // First, while still privileged and before any remap can reuse its number: "0"
            // moves the calling process. A failed join aborts the spawn rather than run the
            // child uncontained [#281, D336].
            if let Some(procs) = cgroup_procs
                && nix::libc::write(procs, b"0".as_ptr().cast(), 1) != 1
            {
                return Err(io::Error::last_os_error());
            }
            // The cwd can itself occupy a destination slot. Consume it before
            // any mapping replaces that descriptor, just like cgroup.procs above.
            if nix::libc::fchdir(working_directory) == -1 {
                return Err(io::Error::last_os_error());
            }
            if descriptors.iter().all(|(source, target)| source == target) {
                // Parent-reserved slots already contain the correct descriptions.
                // dup2(fd, fd) would keep CLOEXEC, so explicitly clear it instead.
                for (source, _) in &descriptors {
                    if nix::libc::fcntl(*source, nix::libc::F_SETFD, 0) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                }
            } else {
                // Snapshot every source above all destinations before overwriting
                // any slot. This preserves chains, cycles and repeated sources.
                // The Vec was allocated before fork; only its integer slots change.
                for (source, _) in &mut descriptors {
                    let duplicate =
                        nix::libc::fcntl(*source, nix::libc::F_DUPFD_CLOEXEC, temporary_floor);
                    if duplicate == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    *source = duplicate;
                }
                for (source, target) in &descriptors {
                    // Also handles an original source == target: dup2(fd, fd)
                    // would retain CLOEXEC, whereas copying from the temporary
                    // descriptor preserves the file description and clears it.
                    if nix::libc::dup2(*source, *target) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    nix::libc::close(*source);
                }
            }
            #[cfg(target_os = "linux")]
            if let Some((uid, gid)) = identity {
                drop_proxy_root(uid, gid)?;
            }
            #[cfg(not(target_os = "linux"))]
            if let Some((uid, gid)) = identity {
                unistd::setgroups(&[]).map_err(errno)?;
                unistd::setgid(unistd::Gid::from_raw(gid)).map_err(errno)?;
                unistd::setuid(unistd::Uid::from_raw(uid)).map_err(errno)?;
            }
            #[cfg(target_os = "linux")]
            set_no_new_privileges()?;
            // Changing the effective UID clears the parent-death signal, so the earlier owner
            // binding no longer holds after the drop. Re-arm it last, then recheck the parent:
            // an owner that died before this point must not leave a listener behind. SIGKILL,
            // because a graceful stop would keep the listeners open while it drains [#281].
            #[cfg(target_os = "linux")]
            {
                nix::sys::prctl::set_pdeathsig(Signal::SIGKILL).map_err(io::Error::from)?;
                if unistd::getppid() != owner {
                    // Keep this error path allocation-free, just like the syscalls above.
                    return Err(io::Error::from_raw_os_error(nix::libc::ESRCH));
                }
            }
            Ok(())
        });
    }
    Ok(())
}

/// Spawn the terminal's program. Every spawn of the builder goes through here, so a test can
/// see that a builder that failed never reached it, whichever step failed.
fn spawn_program(command: &mut Command) -> io::Result<std::process::Child> {
    #[cfg(test)]
    SPAWNED.with(|spawned| spawned.set(true));
    command.spawn()
}

/// Make the PTY master non-blocking. A test can make this step fail, to prove that the builder
/// has started no child when any step before the spawn fails.
fn set_master_nonblocking(master: &File) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_NONBLOCKING.with(std::cell::Cell::get) {
        return Err(io::Error::other("injected non-blocking failure"));
    }
    fcntl(master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(errno)?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Set by a test on its own thread so the next builder call fails before its spawn.
    static FAIL_NONBLOCKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set on the calling thread whenever the builder tries to spawn a child.
    static SPAWNED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Starts a test fixture process with SIGCHLD already blocked on its first
/// thread, so every thread it later creates inherits the block (#754).
///
/// A test that runs the shim loop inside a re-executed test process needs
/// this: libtest's main thread exists before any test code runs, and a
/// thread that accepts SIGCHLD can take and discard the signal the shim's
/// signalfd waits for. The block is applied in `pre_exec`, after the standard
/// library resets the child's signal mask; the mask then survives exec.
#[cfg(test)]
pub(crate) fn block_sigchld_after_exec(command: &mut Command) {
    let mut sigchld = nix::sys::signal::SigSet::empty();
    sigchld.add(Signal::SIGCHLD);
    // SAFETY: one sigprocmask call on a stack copy; no allocation or lock
    // after fork.
    unsafe {
        command.pre_exec(move || sigchld.thread_block().map_err(errno));
    }
}

/// Linux capability syscall header for the calling thread.
#[cfg(target_os = "linux")]
#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: i32,
}

/// One 32-bit word of each Linux capability set.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Linux capability ABI with two 32-bit words per set.
#[cfg(target_os = "linux")]
const CAPABILITY_VERSION: u32 = 0x2008_0522;

/// Strip the service's inheritable capabilities from a terminal child before exec.
///
/// The kernel also lowers every ambient bit removed from the inheritable set.
/// Leave the other sets to normal exec credential handling, including root logins.
/// This runs after fork, so it uses only direct syscalls and stack storage.
#[cfg(target_os = "linux")]
fn clear_terminal_capability_inheritance() -> io::Result<()> {
    let mut header = CapabilityHeader {
        version: CAPABILITY_VERSION,
        pid: 0,
    };
    let mut data = [CapabilityData::default(); 2];
    // SAFETY: both buffers use the fixed Linux capability ABI for the calling thread.
    if unsafe { nix::libc::syscall(nix::libc::SYS_capget, &raw mut header, data.as_mut_ptr()) }
        == -1
    {
        return Err(io::Error::last_os_error());
    }
    if data[0].inheritable == 0 && data[1].inheritable == 0 {
        return Ok(());
    }
    for word in &mut data {
        word.inheritable = 0;
    }
    // SAFETY: the kernel reads both initialized buffers and changes only the calling thread.
    if unsafe { nix::libc::syscall(nix::libc::SYS_capset, &raw const header, data.as_ptr()) } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Drop the proxy to its host account with only the capability needed for low ports.
#[cfg(target_os = "linux")]
fn drop_proxy_root(uid: u32, gid: u32) -> io::Result<()> {
    const CAP_NET_BIND_SERVICE: u32 = 10;
    const CAPABILITY_BIT: u32 = 1 << CAP_NET_BIND_SERVICE;
    const PR_SET_KEEPCAPS: i32 = 8;
    const PR_CAPBSET_DROP: i32 = 24;
    const PR_CAP_AMBIENT: i32 = 47;
    const PR_CAP_AMBIENT_RAISE: u32 = 2;
    const PR_CAP_AMBIENT_CLEAR_ALL: u32 = 4;

    linux_prctl(PR_SET_KEEPCAPS, 1, 0)?;
    for capability in 0..64_u32 {
        if capability == CAP_NET_BIND_SERVICE {
            continue;
        }
        let result = unsafe {
            nix::libc::prctl(
                PR_CAPBSET_DROP,
                nix::libc::c_ulong::from(capability),
                0,
                0,
                0,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(nix::libc::EINVAL) {
                return Err(error);
            }
        }
    }
    unistd::setgroups(&[]).map_err(errno)?;
    unistd::setgid(unistd::Gid::from_raw(gid)).map_err(errno)?;
    unistd::setuid(unistd::Uid::from_raw(uid)).map_err(errno)?;

    let header = CapabilityHeader {
        version: CAPABILITY_VERSION,
        pid: 0,
    };
    let data = [
        CapabilityData {
            effective: CAPABILITY_BIT,
            permitted: CAPABILITY_BIT,
            inheritable: CAPABILITY_BIT,
        },
        CapabilityData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: the kernel reads fixed-layout, initialized capability structures for this process.
    let result =
        unsafe { nix::libc::syscall(nix::libc::SYS_capset, &raw const header, data.as_ptr()) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    linux_prctl(
        PR_CAP_AMBIENT,
        nix::libc::c_ulong::from(PR_CAP_AMBIENT_CLEAR_ALL),
        0,
    )?;
    linux_prctl(
        PR_CAP_AMBIENT,
        nix::libc::c_ulong::from(PR_CAP_AMBIENT_RAISE),
        nix::libc::c_ulong::from(CAP_NET_BIND_SERVICE),
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_no_new_privileges() -> io::Result<()> {
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    linux_prctl(PR_SET_NO_NEW_PRIVS, 1, 0)
}

#[cfg(target_os = "linux")]
fn linux_prctl(
    option: i32,
    argument: nix::libc::c_ulong,
    extra: nix::libc::c_ulong,
) -> io::Result<()> {
    // SAFETY: prctl consumes only the scalar arguments supplied by this module.
    if unsafe { nix::libc::prctl(option, argument, extra, 0, 0) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Let the next program inherit only standard input, output and error.
///
/// Registers a post-fork hook that marks every descriptor above 2 close-on-exec.
/// This is an allowlist: a descriptor reaches the program only if it is one of
/// the three standard handles, or if a hook registered *after* this one admits
/// it by name (the Linux login handoff does, through `inherit_descriptor`). It
/// does not rely on every opener having set CLOEXEC, which on macOS is a second
/// syscall racing other threads' forks (#328 P1). Marking rather than closing
/// keeps Command's private exec-error pipe working until exec succeeds.
pub(crate) fn only_standard_descriptors(command: &mut Command) {
    // SAFETY: the hook makes only async-signal-safe syscalls on stack storage,
    // with no allocation, lock or captured state.
    unsafe {
        command.pre_exec(cloexec_above_stderr);
    }
}

/// Mark descriptors 3 and above close-on-exec (Linux): one `close_range` call
/// on kernels 5.11 and later, otherwise an exact `/proc/self/fd` listing.
#[cfg(target_os = "linux")]
fn cloexec_above_stderr() -> io::Result<()> {
    /// `<linux/close_range.h>`: mark the range close-on-exec instead of closing it.
    const CLOSE_RANGE_CLOEXEC: nix::libc::c_uint = 1 << 2;
    // SAFETY: scalar-argument syscall; the kernel retains nothing.
    let marked = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_close_range,
            3_u32,
            u32::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    if marked == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !matches!(
        error.raw_os_error(),
        Some(nix::libc::ENOSYS | nix::libc::EINVAL)
    ) {
        return Err(error);
    }
    // Kernels before 5.11.
    cloexec_listed_descriptors()
}

/// Mark every open descriptor above 2 close-on-exec by listing
/// `/proc/self/fd`: the fallback for kernels without `CLOSE_RANGE_CLOEXEC`.
///
/// The listing is exact, so no descriptor is skipped however high its number
/// (a walk up to `RLIMIT_NOFILE` misses descriptors opened before the limit
/// was lowered, and a cap misses more; J215 P3-3). It is safe after fork:
/// raw `open` and `getdents64` into stack storage, no allocation. Without a
/// readable `/proc` it fails closed, and the spawn is refused.
#[cfg(target_os = "linux")]
fn cloexec_listed_descriptors() -> io::Result<()> {
    // SAFETY: a NUL-terminated literal path; the kernel copies it.
    let directory = unsafe {
        nix::libc::open(
            c"/proc/self/fd".as_ptr(),
            nix::libc::O_RDONLY | nix::libc::O_DIRECTORY | nix::libc::O_CLOEXEC,
        )
    };
    if directory < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = mark_listed(directory);
    // SAFETY: closing the descriptor opened above; nothing else holds it.
    unsafe { nix::libc::close(directory) };
    result
}

/// Read `linux_dirent64` records from an open `/proc/self/fd` directory and
/// mark each numbered descriptor above 2 (other than the directory) CLOEXEC.
#[cfg(target_os = "linux")]
fn mark_listed(directory: nix::libc::c_int) -> io::Result<()> {
    // u64 storage keeps the records 8-byte aligned, as the kernel writes them.
    let mut storage = [0_u64; 512];
    loop {
        // SAFETY: the kernel writes at most `size_of_val(&storage)` bytes of
        // dirent records into this live buffer and returns how many.
        let read = unsafe {
            nix::libc::syscall(
                nix::libc::SYS_getdents64,
                directory,
                storage.as_mut_ptr(),
                std::mem::size_of_val(&storage),
            )
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        let read = usize::try_from(read).map_err(io::Error::other)?;
        if read == 0 {
            return Ok(());
        }
        // SAFETY: the first `read` bytes were just written by the kernel.
        let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), read) };
        let mut offset = 0;
        while offset + 19 <= read {
            // linux_dirent64: d_ino u64, d_off i64, d_reclen u16, d_type u8, d_name.
            let length = usize::from(u16::from_ne_bytes([bytes[offset + 16], bytes[offset + 17]]));
            if length < 20 || offset + length > read {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut number: nix::libc::c_int = 0;
            let mut digits = 0;
            for &byte in &bytes[offset + 19..offset + length] {
                if byte == 0 {
                    break;
                }
                if !byte.is_ascii_digit() {
                    digits = 0;
                    break;
                }
                number = number
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(nix::libc::c_int::from(byte - b'0')))
                    .ok_or(io::ErrorKind::InvalidData)?;
                digits += 1;
            }
            if digits > 0 && number > 2 && number != directory {
                set_cloexec(number)?;
            }
            offset += length;
        }
    }
}

/// Mark descriptors 3 and above close-on-exec (macOS), listed exactly by
/// `proc_pidinfo(PROC_PIDLISTFDS)`. Fails closed if the list does not fit.
#[cfg(target_os = "macos")]
fn cloexec_above_stderr() -> io::Result<()> {
    each_descriptor_above_stderr(set_cloexec)
}

/// Close every descriptor above standard error in this process (macOS). For
/// the single-threaded session-shell entry, while it still runs as root.
#[cfg(target_os = "macos")]
pub(crate) fn close_above_stderr() -> io::Result<()> {
    each_descriptor_above_stderr(|descriptor| {
        // SAFETY: closing a listed descriptor this process owns; nothing in
        // this fresh single-threaded entry holds it.
        if unsafe { nix::libc::close(descriptor) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(nix::libc::EBADF) {
                return Err(error);
            }
        }
        Ok(())
    })
}

/// Call `action` for each open descriptor above 2, from one kernel listing
/// into stack storage (safe after fork: no allocation). When more descriptors
/// are open than the listing holds, every number up to the process's
/// descriptor limit is visited instead, so none is ever skipped.
#[cfg(target_os = "macos")]
fn each_descriptor_above_stderr(
    mut action: impl FnMut(nix::libc::c_int) -> io::Result<()>,
) -> io::Result<()> {
    /// `<sys/proc_info.h>`: list the open descriptors of a process.
    const PROC_PIDLISTFDS: nix::libc::c_int = 1;
    #[repr(C)]
    #[derive(Clone, Copy)]
    /// One `proc_fdinfo` record: a descriptor number and its kind (8 bytes).
    struct FdInfo {
        descriptor: i32,
        kind: u32,
    }
    /// 16 KiB of stack: within Clippy's large-array bound and fork-safe.
    const SLOTS: usize = 2048;
    let mut list = [FdInfo {
        descriptor: -1,
        kind: 0,
    }; SLOTS];
    let size =
        i32::try_from(std::mem::size_of_val(&list)).map_err(|_| io::ErrorKind::InvalidData)?;
    // SAFETY: the kernel writes at most `size` bytes of proc_fdinfo records
    // (8 bytes each, layout matching FdInfo) and reports how many it wrote.
    let written = unsafe {
        nix::libc::proc_pidinfo(
            nix::libc::getpid(),
            PROC_PIDLISTFDS,
            0,
            list.as_mut_ptr().cast(),
            size,
        )
    };
    if written <= 0 {
        return Err(io::Error::last_os_error());
    }
    let count = usize::try_from(written).map_err(|_| io::ErrorKind::InvalidData)?
        / std::mem::size_of::<FdInfo>();
    if count >= SLOTS {
        // The listing may be truncated: walk every possible number instead.
        // SAFETY: getdtablesize takes no arguments and only reads limits.
        let limit = unsafe { nix::libc::getdtablesize() };
        let highest = list.iter().map(|entry| entry.descriptor).max().unwrap_or(0);
        for descriptor in 3..=limit.max(highest) {
            action(descriptor)?;
        }
        return Ok(());
    }
    for entry in &list[..count] {
        if entry.descriptor > 2 {
            action(entry.descriptor)?;
        }
    }
    Ok(())
}

/// Set close-on-exec on one descriptor; an already-closed one is fine.
pub(crate) fn set_cloexec(descriptor: nix::libc::c_int) -> io::Result<()> {
    // SAFETY: fcntl on a scalar descriptor is async-signal-safe.
    let flags = unsafe { nix::libc::fcntl(descriptor, nix::libc::F_GETFD) };
    if flags < 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(nix::libc::EBADF) {
            Ok(())
        } else {
            Err(error)
        };
    }
    // SAFETY: as above.
    if unsafe {
        nix::libc::fcntl(
            descriptor,
            nix::libc::F_SETFD,
            flags | nix::libc::FD_CLOEXEC,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn prepare_independent_session(command: &mut Command) {
    // SAFETY: setsid is async-signal-safe, with no inherited Rust state touched.
    unsafe {
        command.pre_exec(|| unistd::setsid().map(|_| ()).map_err(errno));
    }
}

/// Give a forked child the default disposition for every signal and an empty
/// signal mask, so the program it execs never inherits the shim runtime's
/// handlers or blocked signals. Uses only async-signal-safe calls.
fn reset_child_signals() -> io::Result<()> {
    // SAFETY: zero initializes sigaction's storage; sigemptyset initializes its
    // mask before any syscall consumes it. All pointers refer to live stack data.
    let mut action: nix::libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = nix::libc::SIG_DFL;
    unsafe { nix::libc::sigemptyset(&raw mut action.sa_mask) };
    // Darwin has no real-time signals: its signals are 1..NSIG-1 (31).
    #[cfg(target_os = "linux")]
    let last = nix::libc::SIGRTMAX();
    #[cfg(target_os = "macos")]
    let last = 31;
    for signal in 1..=last {
        if signal == nix::libc::SIGKILL || signal == nix::libc::SIGSTOP {
            continue;
        }
        // SAFETY: action is initialized; null oldact requests no prior value.
        if unsafe { nix::libc::sigaction(signal, &raw const action, std::ptr::null_mut()) } == -1 {
            let error = io::Error::last_os_error();
            // libc reserves internal thread signals, which sigaction refuses.
            if error.raw_os_error() != Some(nix::libc::EINVAL) {
                return Err(error);
            }
        }
    }
    // Reset dispositions before unblocking so a pending signal never runs an
    // inherited runtime handler in the forked address space.
    nix::sys::signal::SigSet::empty()
        .thread_set_mask()
        .map_err(errno)
}

/// Programs a product process starts keep the transparent-huge-page policy the
/// process was started with, even after it turned THP off for itself (#522).
#[cfg(all(test, target_os = "linux"))]
mod transparent_huge_page_tests {
    use super::*;

    /// What a started `/bin/sh` reads from its own kernel record: `1` means
    /// THP may be used, `0` that it is off.
    fn thp_enabled(mut command: Command) -> String {
        let output = command
            .args([
                "-c",
                "sed -n 's/^THP_enabled:[[:space:]]*//p' /proc/self/status",
            ])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    /// The test process plays the infraternal agent: started with THP allowed,
    /// it records that at startup, then turns THP off for itself the way the
    /// mesh engine does when `GotaTun` starts. A plain child inherits the
    /// opt-out (the kernel's rule, and the bug on dev); a prepared child, which
    /// is how shims and every other started program are launched, gets the
    /// launcher's policy back. The shim's per-session step reports the recorded
    /// policy for the shell, and an in-place restart execs with it and
    /// restores the opt-out if the exec is refused.
    #[test]
    fn started_programs_get_the_launchers_policy_back() {
        set_thp_disabled(0).unwrap();
        assert_eq!(record_launcher_thp().unwrap(), 0);
        set_thp_disabled(1).unwrap();
        // Only the first record counts: re-entered startup keeps the original.
        assert_eq!(record_launcher_thp().unwrap(), 0);
        assert_eq!(thp_enabled(Command::new("/bin/sh")), "0");
        let mut prepared = Command::new("/bin/sh");
        prepare_child(&mut prepared);
        assert_eq!(thp_enabled(prepared), "1");
        assert_eq!(disable_shim_thp().unwrap(), Some(0));
        assert_eq!(read_thp_disabled().unwrap() & 1, 1);
        let during_exec = with_launcher_thp(read_thp_disabled).unwrap();
        assert_eq!(
            during_exec, 0,
            "the new image starts with the launcher's policy"
        );
        assert_eq!(
            read_thp_disabled().unwrap() & 1,
            1,
            "a refused exec keeps the opt-out"
        );
        set_thp_disabled(0).unwrap();
    }

    /// Set in the environment of [`process_opt_out_fixture`]'s fresh process:
    /// the launcher policy (`0` or `1`) it was started with.
    const OPT_OUT_FIXTURE: &str = "INFRATERNAL_THP_OPT_OUT_FIXTURE";

    /// Body of [`static_builds_opt_out_but_children_keep_the_launchers_policy`],
    /// run in a fresh copy of the test binary so its startup record is the
    /// first one, as in a real `main`. Without the fixture variable it does
    /// nothing.
    #[test]
    fn process_opt_out_fixture() {
        let Ok(launcher) = std::env::var(OPT_OUT_FIXTURE) else {
            return;
        };
        let launcher: nix::libc::c_int = launcher.parse().unwrap();
        assert_eq!(read_thp_disabled().unwrap(), launcher);
        assert_eq!(disable_process_thp().unwrap(), launcher);
        assert_eq!(read_thp_disabled().unwrap() & 1, 1, "the process opts out");
        assert_eq!(
            launcher_thp(),
            Some(launcher),
            "recorded before the opt-out"
        );
        let enabled = if launcher == 0 { "1" } else { "0" };
        assert_eq!(thp_enabled(Command::new("/bin/sh")), "0");
        let mut prepared = Command::new("/bin/sh");
        prepare_child(&mut prepared);
        assert_eq!(thp_enabled(prepared), enabled, "started programs");
        assert_eq!(disable_shim_thp().unwrap(), Some(launcher), "PTY shells");
        assert_eq!(with_launcher_thp(read_thp_disabled).unwrap(), launcher);
    }

    /// Static builds turn THP off first thing in `main` with
    /// [`disable_process_thp`] (#522). Under a launcher that allows THP and
    /// under one that turned it off, the process ends up with THP off, while
    /// the programs it starts, the PTY shell's policy and a restarted image
    /// all get the launcher's policy, because the record comes first.
    #[test]
    fn static_builds_opt_out_but_children_keep_the_launchers_policy() {
        for launcher in [0, 1] {
            let mut fixture = Command::new(std::env::current_exe().unwrap());
            fixture
                .args([
                    "--exact",
                    "pty::transparent_huge_page_tests::process_opt_out_fixture",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(OPT_OUT_FIXTURE, launcher.to_string());
            // SAFETY: one prctl syscall with integer arguments; no allocation
            // or lock after fork.
            unsafe {
                fixture.pre_exec(move || set_thp_disabled(launcher));
            }
            let output = fixture.output().unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "launcher {launcher}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

/// The standard-descriptor allowlist (#328 P1): a planted descriptor without
/// close-on-exec must not reach a child, on its own or through a PTY shell.
#[cfg(test)]
mod descriptor_allowlist_tests {
    use super::*;

    /// These tests fork while descriptors are planted; run them one at a time.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A descriptor with no CLOEXEC flag, as a careless or racing opener leaves
    /// it, at a high number no other test's descriptors will reuse.
    fn planted() -> (File, File) {
        let file = File::open("/dev/null").unwrap();
        let copy = fcntl(&file, FcntlArg::F_DUPFD(50)).unwrap(); // no CLOEXEC
        // SAFETY: F_DUPFD returned a fresh descriptor owned by nothing else.
        (file, unsafe { File::from_raw_fd(copy) })
    }

    /// Whether `/bin/sh` in a child holds the descriptor open.
    fn child_reads(descriptor: i32, allowlist: bool) -> bool {
        let mut command = Command::new("/bin/sh");
        // `[` is a builtin: it checks the shell's own descriptor table. (dash
        // cannot redirect from descriptors above 9.)
        command.args(["-c", &format!("[ -e /dev/fd/{descriptor} ]")]);
        command.stderr(Stdio::null());
        if allowlist {
            prepare_helper_child(&mut command);
        }
        command.status().unwrap().success()
    }

    #[test]
    /// A planted descriptor is open in a plain child and absent in one behind the allowlist hook.
    fn only_standard_descriptors_reach_the_child() {
        let _serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_file, copy) = planted();
        let descriptor = copy.as_raw_fd();
        assert!(
            child_reads(descriptor, false),
            "the fixture must plant a live descriptor"
        );
        assert!(
            !child_reads(descriptor, true),
            "a planted descriptor reached the child"
        );
    }

    /// The pre-5.11 fallback finds a descriptor above the (lowered) descriptor
    /// limit: the child lowers its soft `RLIMIT_NOFILE` below the planted
    /// number, runs the fallback, and the shell must not see it (J215 P3-3).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_listing_fallback_marks_descriptors_above_the_limit() {
        let _serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let file = File::open("/dev/null").unwrap();
        let high = fcntl(&file, FcntlArg::F_DUPFD(200)).unwrap(); // no CLOEXEC
        // SAFETY: F_DUPFD returned a fresh descriptor owned by nothing else.
        let _high = unsafe { File::from_raw_fd(high) };
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &format!("[ -e /dev/fd/{high} ]")]);
        // SAFETY: setrlimit and the listing fallback are async-signal-safe
        // syscalls on stack storage.
        unsafe {
            command.pre_exec(|| {
                let lowered = nix::libc::rlimit {
                    rlim_cur: 64,
                    rlim_max: nix::libc::RLIM_INFINITY,
                };
                let mut current = nix::libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if nix::libc::getrlimit(nix::libc::RLIMIT_NOFILE, &raw mut current) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let lowered = nix::libc::rlimit {
                    rlim_max: current.rlim_max,
                    ..lowered
                };
                if nix::libc::setrlimit(nix::libc::RLIMIT_NOFILE, &raw const lowered) != 0 {
                    return Err(io::Error::last_os_error());
                }
                cloexec_listed_descriptors()
            });
        }
        assert!(
            !command.status().unwrap().success(),
            "descriptor {high} above the lowered limit reached the child"
        );
    }

    /// A failure of any step before the spawn starts no child (#629).
    ///
    /// The shim seals a failed start as an exit and releases the person's attribution, which
    /// is only safe when the builder never spawned. The builder records every spawn it makes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_builder_failure_before_the_spawn_starts_no_child() {
        let program = ["/bin/sh", "-c", "exit 0"].map(std::ffi::OsString::from);
        SPAWNED.with(|spawned| spawned.set(false));
        FAIL_NONBLOCKING.with(|fail| fail.set(true));
        let result =
            Pty::spawn_with_command(Uid::effective().as_raw(), 80, 24, false, &program, None);
        FAIL_NONBLOCKING.with(|fail| fail.set(false));
        assert!(result.is_err(), "the injected failure reaches the caller");
        assert!(
            !SPAWNED.with(std::cell::Cell::get),
            "the builder spawned a child before it failed"
        );
    }

    /// A Linux PTY program gets its terminal handles and starts without service capability inheritance.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pty_program_inherits_only_its_terminal() {
        use std::io::Read as _;
        if !super::capability_fixture::enter(
            module_path!().to_owned() + "::a_pty_program_inherits_only_its_terminal",
        ) {
            return;
        }
        let _serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_file, copy) = planted();
        // Keep the terminal open until the marker is read: Linux may drop
        // output that is still pending when the terminal hangs up.
        let probe = format!(
            "exec 2>/dev/null; if [ -e /dev/fd/{} ]; then echo DESCRIPTOR-LEAKED; \
             else while read -r field value; do \
             case \"$field\" in CapInh:|CapAmb:|CapEff:) printf '%s %s\\n' \"$field\" \"$value\";; esac; \
             done </proc/self/status; echo DESCRIPTOR-CLEAN; fi; sleep 30",
            copy.as_raw_fd()
        );
        let program = ["/bin/sh", "-c", probe.as_str()].map(std::ffi::OsString::from);
        let mut pty =
            Pty::spawn_with_command(Uid::effective().as_raw(), 80, 24, false, &program, None)
                .unwrap();
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !output
            .windows(16)
            .any(|w| w == b"DESCRIPTOR-CLEAN" || w.starts_with(b"DESCRIPTOR-LEAKE"))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "no probe output: {output:?}"
            );
            let mut chunk = [0; 256];
            match pty.master.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => output.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) if error.raw_os_error() == Some(nix::libc::EIO) => break,
                Err(error) => panic!("{error}"),
            }
        }
        let _ = pty.child.kill();
        let _ = pty.child.wait();
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("DESCRIPTOR-CLEAN"), "{text}");
        assert!(text.contains("CapInh: 0000000000000000"), "{text}");
        assert!(text.contains("CapAmb: 0000000000000000"), "{text}");
        if !Uid::effective().is_root() {
            assert!(text.contains("CapEff: 0000000000000000"), "{text}");
        }
    }
}

/// A private Linux fixture that starts a test with a nonzero inheritable and ambient mask.
///
/// An ordinary account has no capabilities to raise, so a plain test starts with empty masks and
/// never reaches the clearing code (#657). The test binary runs itself again, and the helper
/// process enters a private user namespace that maps this account to itself, which gives it the
/// capabilities it needs to raise one inheritable and ambient bit. The bit survives `exec` as
/// the account's ambient capability. Nothing outside that namespace changes.
#[cfg(all(test, target_os = "linux"))]
mod capability_fixture {
    use std::{ffi::CString, os::unix::process::CommandExt as _, process::Command};

    /// `CAP_NET_BIND_SERVICE`, the capability the service itself keeps for low ports.
    const BIT: u32 = 10;
    /// Set in the helper process so that it runs the test body instead of starting another helper.
    const MARKER: &str = "INFRATERNAL_CAPABILITY_FIXTURE";

    /// Return true when the caller must run its test body, now in the capability-bearing helper.
    /// In the first process this starts the helper for `name`, asserts that it passes, and returns false.
    pub(super) fn enter(name: impl AsRef<str>) -> bool {
        if std::env::var_os(MARKER).is_some() {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            for field in ["CapInh:", "CapAmb:"] {
                assert!(
                    status.lines().any(|line| line
                        .strip_prefix(field)
                        .is_some_and(|mask| !mask.trim().trim_start_matches('0').is_empty())),
                    "the fixture must start with a nonzero {field} mask:\n{status}"
                );
            }
            return true;
        }
        let name = name.as_ref();
        let test = name
            .split_once("::")
            .map_or(name, |(_, rest)| rest)
            .to_owned();
        let uid = nix::unistd::Uid::effective().as_raw();
        let gid = nix::unistd::Gid::effective().as_raw();
        // Prepare every buffer before fork: the callback below allocates nothing.
        let uid_map = CString::new(format!("{uid} {uid} 1\n")).unwrap();
        let gid_map = CString::new(format!("{gid} {gid} 1\n")).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", &test, "--test-threads=1", "--nocapture"])
            .env(MARKER, "1");
        // SAFETY: the callback runs after fork and uses only direct syscalls on prepared buffers.
        unsafe {
            command.pre_exec(move || {
                if nix::libc::unshare(nix::libc::CLONE_NEWUSER) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                write_file(c"/proc/self/setgroups", b"deny")?;
                write_file(c"/proc/self/uid_map", uid_map.as_bytes())?;
                write_file(c"/proc/self/gid_map", gid_map.as_bytes())?;
                let mut header = [0x2008_0522_u32, 0];
                let mut data = [0_u32; 6];
                if nix::libc::syscall(
                    nix::libc::SYS_capget,
                    header.as_mut_ptr(),
                    data.as_mut_ptr(),
                ) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                // Each word is effective, permitted, inheritable; the bit sits in the low word.
                data[2] = 1 << BIT;
                if nix::libc::syscall(nix::libc::SYS_capset, header.as_ptr(), data.as_ptr()) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                // PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE
                if nix::libc::prctl(47, 2, nix::libc::c_ulong::from(BIT), 0, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command
            .output()
            .expect("start the capability fixture (it needs unprivileged user namespaces)");
        assert!(
            output.status.success(),
            "{test} failed inside the capability fixture:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    /// Write one short procfs file with direct syscalls, safe to call between fork and exec.
    fn write_file(path: &std::ffi::CStr, bytes: &[u8]) -> std::io::Result<()> {
        // SAFETY: the path is NUL-terminated and the buffer is valid for its length.
        unsafe {
            let fd = nix::libc::open(path.as_ptr(), nix::libc::O_WRONLY);
            if fd == -1 {
                return Err(std::io::Error::last_os_error());
            }
            let written = nix::libc::write(fd, bytes.as_ptr().cast(), bytes.len());
            let error = std::io::Error::last_os_error();
            nix::libc::close(fd);
            if usize::try_from(written).ok() != Some(bytes.len()) {
                return Err(error);
            }
        }
        Ok(())
    }
}

/// Real exec regressions for leg-B isolation and controller-owned sessions.
#[cfg(test)]
mod isolated_spawn_tests {
    use super::*;
    use std::io::{BufRead as _, Write as _};

    /// The allowlist also excludes fd3 and leaves Rust's exec error channel usable.
    #[test]
    fn isolated_exec_excludes_fd3_and_keeps_exec_errors() {
        let source = File::open("/dev/null").unwrap();
        let duplicate = fcntl(&source, FcntlArg::F_DUPFD_CLOEXEC(4)).unwrap();
        // SAFETY: fcntl returned a fresh descriptor owned exactly once here.
        let source = unsafe { File::from_raw_fd(duplicate) };
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "test ! -e /proc/self/fd/3"]);
        // SAFETY: the fixture captures one live fd and only duplicates it in
        // the child. It never replaces a descriptor in the parent test runner.
        unsafe {
            command.pre_exec(move || {
                if nix::libc::dup2(source.as_raw_fd(), 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        prepare_helper_child(&mut command);
        assert!(command.status().unwrap().success());

        let mut missing = Command::new("/nonexistent/infraternal-spawn-fixture");
        prepare_helper_child(&mut missing);
        assert_eq!(missing.spawn().unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    /// Starting an independent child session leaves the parent's session in place.
    #[test]
    fn owned_child_has_an_independent_session_without_changing_parent() {
        let original = unistd::getsid(None).unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf 'ready\\n'; read line"]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        prepare_helper_child(&mut command);
        prepare_independent_session(&mut command);
        let mut child = command.spawn().unwrap();
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let pid = unistd::Pid::from_raw(child.id().try_into().unwrap());
        let session = unistd::getsid(Some(pid));
        child.stdin.take().unwrap().write_all(b"done\n").unwrap();
        let status = child.wait().unwrap();
        assert_eq!(ready, "ready\n");
        assert_eq!(session.unwrap(), pid);
        assert!(status.success());
        assert_eq!(unistd::getsid(None).unwrap(), original);
    }
}

/// Exercise pin inheritance with closed reserved slots in a private process.
#[cfg(all(test, feature = "host-login"))]
mod pin_exec_error_tests {
    use super::*;

    #[test]
    fn captured_pin_becomes_private_before_descendant_exec() {
        const FIXTURE: &str = "INFRATERNAL_PIN_PRIVATE_FIXTURE";
        if let Some(path) = std::env::var_os(FIXTURE) {
            let path = std::path::Path::new(&path);
            assert!(path.is_dir());
            protect_login_process_at(path).unwrap();
            assert!(
                Command::new("/bin/sh")
                    .args(["-c", "test ! -e \"$1\"", "pin-private"])
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
            return;
        }
        let process = File::open("/proc/self").unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "pty::pin_exec_error_tests::captured_pin_becomes_private_before_descendant_exec",
            "--nocapture",
        ]);
        let path = inherit_login_process(&mut command, &process).unwrap();
        let descriptor = crate::login_ready::inherited_pin_descriptor(&path)
            .unwrap()
            .unwrap();
        command.env(FIXTURE, path);
        assert!(command.status().unwrap().success());
        // SAFETY: Command still owns the captured descriptor. Inspect only its
        // flags; preparing the child's copy must not change the parent's flags.
        let flags = unsafe { nix::libc::fcntl(descriptor, nix::libc::F_GETFD) };
        assert_ne!(flags & nix::libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn inherited_pin_preserves_exec_failure_with_fd5_closed() {
        const FIXTURE: &str = "INFRATERNAL_PIN_EXEC_ERROR_FIXTURE";
        if std::env::var_os(FIXTURE).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "pty::pin_exec_error_tests::inherited_pin_preserves_exec_failure_with_fd5_closed",
                    "--nocapture",
                ])
                .env(FIXTURE, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        // Only this fresh synchronous fixture changes its own fd table. Leave
        // slots 4/5 free for Command's private exec-error pipe; never close
        // descriptors in the parent or the parallel test runner.
        for descriptor in [3, 4, 5] {
            let _ = unistd::close(descriptor);
        }
        let process = File::open("/proc/self").unwrap();
        let mut command = Command::new("/nonexistent/infraternal-pin-exec-fixture");
        inherit_login_process(&mut command, &process).unwrap();
        let error = match command.spawn() {
            Ok(mut child) => {
                let _ = child.wait();
                panic!("pin inheritance hid the missing executable");
            }
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}

/// The Linux PTY child: the account's shell with an explicit environment,
/// dropping to the account in `pre_exec` after it becomes the session leader.
#[cfg(target_os = "linux")]
fn linux_command(
    user: &User,
    slave: File,
    readiness: bool,
    program: &[std::ffi::OsString],
    child_thp: Option<nix::libc::c_int>,
) -> io::Result<Command> {
    let name =
        CString::new(user.name.clone()).map_err(|_| io::Error::other("invalid login name"))?;
    let directory = CString::new(user.dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("invalid home directory"))?;
    let root = Uid::effective().is_root();
    let groups = if root {
        unistd::getgrouplist(&name, user.gid).map_err(errno)?
    } else {
        Vec::new()
    };
    let target_uid = user.uid;
    let group = user.gid;
    let shell = if readiness || user.shell.as_os_str().is_empty() {
        Path::new("/bin/sh")
    } else {
        user.shell.as_path()
    };
    let mut command = session_command(shell, readiness, program);
    command
        .env_clear()
        .env("HOME", &user.dir)
        .env("USER", &user.name)
        .env("LOGNAME", &user.name)
        .env("SHELL", shell)
        .envs(TERMINAL_ENVIRONMENT)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));
    // Keep only locale values from the host environment; all other inherited
    // variables stay scrubbed, and an explicit user locale remains authoritative.
    for (name, value) in crate::session_locale_environment() {
        command.env(name, value);
    }
    // Preserve zsh's supported profile location for isolated canaries.
    // Only from a directory the person or root controls (#328 P3-1).
    if let Some(directory) = crate::shell_startup::zsh_directory(user) {
        command.env("ZDOTDIR", directory);
    }
    // SAFETY: the callback runs after fork, uses only libc-backed syscalls
    // and existing immutable data, and neither allocates nor takes locks.
    // Descriptor 0 is Command's installed slave; privilege order prevents
    // retaining supplementary root groups after dropping uid.
    prepare_child(&mut command);
    only_standard_descriptors(&mut command);
    unsafe {
        command.pre_exec(move || {
            restore_child_thp(child_thp)?;
            unistd::setsid().map_err(errno)?;
            if nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if root {
                unistd::setgroups(&groups).map_err(errno)?;
                unistd::setgid(group).map_err(errno)?;
                unistd::setuid(target_uid).map_err(errno)?;
            }
            clear_terminal_capability_inheritance()?;
            // CStr uses the preallocated pointer without allocating after fork.
            // Validate home traversal as the target uid, after dropping root.
            unistd::chdir(directory.as_c_str()).map_err(errno)?;
            Ok(())
        });
    }
    Ok(command)
}

/// The Darwin PTY child: the private session-shell entry (behind `launchctl
/// asuser` for a GUI login) with the slave as its standard handles. It becomes
/// the terminal's session leader here and drops privileges after exec.
#[cfg(target_os = "macos")]
fn darwin_command(
    user: &User,
    slave: File,
    readiness: bool,
    program: &[std::ffi::OsString],
) -> io::Result<Command> {
    let start = if readiness {
        crate::session_shell::Start::Readiness
    } else if program.is_empty() {
        crate::session_shell::Start::Login
    } else {
        crate::session_shell::Start::Program
    };
    let mut command = crate::session_shell::command(user, start, program)?;
    command
        .envs(TERMINAL_ENVIRONMENT)
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));
    for (name, value) in crate::session_locale_environment() {
        command.env(name, value);
    }
    // macOS never forwards ZDOTDIR: zsh would run startup code from a
    // directory the root agent's environment named (#328 P3-1).
    prepare_child(&mut command);
    only_standard_descriptors(&mut command);
    lead_terminal(&mut command);
    Ok(command)
}

/// Make the PTY child the leader of a fresh session whose controlling terminal
/// is its standard input (the slave). Privileges stay root until the private
/// session-shell entry drops them after exec (`session_shell`).
#[cfg(target_os = "macos")]
fn lead_terminal(command: &mut Command) {
    // SAFETY: setsid and ioctl are async-signal-safe and use no captured
    // allocation or lock; Command has installed the slave as descriptor 0.
    unsafe {
        command.pre_exec(|| {
            unistd::setsid().map_err(errno)?;
            if nix::libc::ioctl(0, nix::libc::TIOCSCTTY.into(), 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// The Darwin shell for the non-worker login path: the same private entry as
/// `spawn_with_command`. Inherited host-login environments are Linux-only.
#[cfg(target_os = "macos")]
fn shell_command(user: &User, inherited: bool, readiness: bool) -> io::Result<Command> {
    if inherited {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let start = if readiness {
        crate::session_shell::Start::Readiness
    } else {
        crate::session_shell::Start::Login
    };
    let mut command = crate::session_shell::command(user, start, &[])?;
    command
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor");
    for (name, value) in crate::session_locale_environment() {
        command.env(name, value);
    }
    // macOS never forwards ZDOTDIR: zsh would run startup code from a
    // directory the root agent's environment named (#328 P3-1).
    prepare_child(&mut command);
    only_standard_descriptors(&mut command);
    lead_terminal(&mut command);
    Ok(command)
}

/// Build the Linux login shell with either the broker's host login environment
/// or the standalone PTY's explicit environment. Both use the same shell setup.
#[cfg(target_os = "linux")]
fn shell_command(user: &User, inherited: bool, readiness: bool) -> io::Result<Command> {
    let name =
        CString::new(user.name.clone()).map_err(|_| io::Error::other("invalid login name"))?;
    let directory = CString::new(user.dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("invalid home directory"))?;
    let root = Uid::effective().is_root();
    let groups = if root {
        unistd::getgrouplist(&name, user.gid).map_err(errno)?
    } else {
        Vec::new()
    };
    let target_uid = user.uid;
    let group = user.gid;
    let shell = if readiness || user.shell.as_os_str().is_empty() {
        std::path::PathBuf::from("/bin/sh")
    } else {
        user.shell.clone()
    };
    let mut command = Command::new(&shell);
    let login_name = format!(
        "-{}",
        shell.file_name().unwrap_or_default().to_string_lossy()
    );
    // PAM establishes this environment once per login. Snapshot it before
    // readiness so each terminal avoids rebuilding the inherited environment;
    // explicit account variables and the per-terminal marker still win below.
    command.env_clear();
    if inherited {
        command.envs(std::env::vars_os());
    }
    if readiness {
        command.args(["-c", "read -r line; printf 'infraternal-ready\\n'"]);
    } else {
        command.arg0(login_name);
    }
    command
        .env("HOME", &user.dir)
        .env("USER", &user.name)
        .env("LOGNAME", &user.name)
        .env("SHELL", &shell)
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    // Legacy terminals preserve only host locale variables; real login shells
    // retain the locale selected by the host PAM session.
    if !inherited {
        for (name, value) in crate::session_locale_environment() {
            command.env(name, value);
        }
    }
    // Preserve zsh's supported profile location for isolated canaries.
    // Only from a directory the person or root controls (#328 P3-1).
    if let Some(directory) = crate::shell_startup::zsh_directory(user) {
        command.env("ZDOTDIR", directory);
    }
    // SAFETY: the callback runs after fork, uses only libc-backed syscalls
    // and existing immutable data, and neither allocates nor takes locks.
    // Descriptor 0 is Command's installed slave; privilege order prevents
    // retaining supplementary root groups after dropping uid.
    prepare_child(&mut command);
    only_standard_descriptors(&mut command);
    unsafe {
        command.pre_exec(move || {
            unistd::setsid().map_err(errno)?;
            if nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if root {
                unistd::setgroups(&groups).map_err(errno)?;
                unistd::setgid(group).map_err(errno)?;
                unistd::setuid(target_uid).map_err(errno)?;
            }
            clear_terminal_capability_inheritance()?;
            // CStr uses the preallocated pointer without allocating after fork.
            // Validate home traversal as the target uid, after dropping root.
            unistd::chdir(directory.as_c_str()).map_err(errno)?;
            Ok(())
        });
    }
    if !readiness {
        crate::shell_startup::configure(&mut command, &shell, true, inherited);
    }
    Ok(command)
}

fn spawn_shell(
    user: &User,
    slave: File,
    session: &[u8; 16],
    inherited: bool,
    readiness: bool,
) -> io::Result<Child> {
    spawn_command(
        &mut shell_command(user, inherited, readiness)?,
        slave,
        session,
    )
}

// All descriptor clones exist before mutating the reusable command. Clear its
// stdio on both spawn success and failure: retaining even one slave would hide
// terminal EOF and keep a cancelled shell's device alive for the whole login.
fn spawn_command(command: &mut Command, slave: File, session: &[u8; 16]) -> io::Result<Child> {
    let input = slave.try_clone()?;
    let output = slave.try_clone()?;
    command.env("INFRATERNAL_SESSION", session_marker(session));
    command
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::from(slave));
    let result = command.spawn();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    result
}

/// One PAM login's immutable shell setup; each spawn owns a fresh terminal and
/// session marker. No terminal descriptors or child buffers are retained here.
#[cfg(feature = "host-login")]
pub(crate) struct LoginShell {
    command: Command,
    uid: Uid,
}

#[cfg(feature = "host-login")]
impl LoginShell {
    pub(crate) fn new(user: &User) -> io::Result<Self> {
        if user.uid != Uid::effective() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            command: shell_command(user, true, false)?,
            uid: user.uid,
        })
    }

    pub(crate) fn spawn(&mut self, slave: File, session: &[u8; 16]) -> io::Result<Child> {
        if self.uid != Uid::effective() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        spawn_command(&mut self.command, slave, session)
    }
}

/// Send exactly one terminal descriptor alongside the fixed session identity.
#[cfg(feature = "host-login")]
pub(crate) fn send_terminal(
    peer: &std::os::unix::net::UnixStream,
    session: &[u8; 16],
) -> io::Result<()> {
    send_terminal_from(peer, &io::stdin(), session)
}

#[cfg(feature = "host-login")]
pub(crate) fn send_terminal_from(
    peer: &std::os::unix::net::UnixStream,
    terminal: &impl std::os::fd::AsFd,
    session: &[u8; 16],
) -> io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    if !unistd::isatty(terminal).map_err(errno)? {
        return Err(io::Error::other("login request requires a terminal slave"));
    }
    let fds = [terminal.as_fd().as_raw_fd()];
    let bytes = [std::io::IoSlice::new(session)];
    let size = sendmsg::<()>(
        peer.as_raw_fd(),
        &bytes,
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map_err(errno)?;
    if size != session.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

#[cfg(feature = "host-login")]
pub(crate) enum LoginRequest {
    Ready,
    Stop,
    Terminal(File, [u8; 16]),
}

/// A descriptor is transferred once into File, including malformed-message cleanup.
#[cfg(feature = "host-login")]
pub(crate) fn receive_terminal(peer: &std::os::unix::net::UnixStream) -> io::Result<LoginRequest> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    let mut bytes = [0; 16];
    let mut ancillary = nix::cmsg_space!([i32; 253]);
    let mut files = Vec::new();
    let (length, truncated) = {
        let mut buffers = [std::io::IoSliceMut::new(&mut bytes)];
        let received = recvmsg::<()>(
            peer.as_raw_fd(),
            &mut buffers,
            Some(&mut ancillary),
            MsgFlags::MSG_CMSG_CLOEXEC | MsgFlags::MSG_WAITALL,
        )
        .map_err(errno)?;
        for message in received.cmsgs().map_err(errno)? {
            if let ControlMessageOwned::ScmRights(fds) = message {
                for fd in fds {
                    // SAFETY: SCM_RIGHTS installs fresh descriptors in this process;
                    // MSG_CMSG_CLOEXEC protects exec and File owns each exactly once.
                    files.push(unsafe { File::from_raw_fd(fd) });
                }
            }
        }
        (
            received.bytes,
            received
                .flags
                .intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC),
        )
    };
    if truncated {
        return Err(io::Error::other("truncated login descriptor request"));
    }
    match crate::login::decode_header(&bytes[..length], files.len())? {
        crate::login::RequestHeader::Ready => Ok(LoginRequest::Ready),
        crate::login::RequestHeader::Stop => Ok(LoginRequest::Stop),
        crate::login::RequestHeader::Terminal(session) => {
            let file = files
                .pop()
                .ok_or_else(|| io::Error::other("missing login terminal"))?;
            if !unistd::isatty(&file).map_err(errno)? {
                return Err(io::Error::other("login descriptor is not a terminal"));
            }
            Ok(LoginRequest::Terminal(file, session))
        }
    }
}

/// Transfer the live broker connection, so shell exit does not release terminal ownership.
#[cfg(feature = "host-login")]
pub(crate) fn notify_started(peer: &std::os::unix::net::UnixStream) -> io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let descriptors = [peer.as_raw_fd()];
    let buffers = [std::io::IoSlice::new(b"A")];
    if sendmsg::<()>(
        4,
        &buffers,
        &[ControlMessage::ScmRights(&descriptors)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map_err(errno)?
        != 1
    {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn session_marker(session: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    session
        .iter()
        .fold(String::with_capacity(32), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Open a CLOEXEC process lifetime descriptor without signalling or attaching to the process.
/// The caller must authenticate the PID and recheck its birth identity after registration.
#[cfg(target_os = "linux")]
pub(super) fn process_exit_descriptor(pid: u32) -> io::Result<std::os::fd::OwnedFd> {
    let pid = i32::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if pid == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: pidfd_open takes only a positive integer PID and zero flags, no
    // pointers. It returns a new CLOEXEC descriptor, or -1 with errno. Using
    // the syscall avoids libc-version requirements on distribution-independent
    // musl binaries. No other code owns the returned descriptor.
    let result = unsafe { nix::libc::syscall(nix::libc::SYS_pidfd_open, pid, 0_u32) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    let fd = i32::try_from(result).map_err(io::Error::other)?;
    // SAFETY: a successful pidfd_open returns exactly one owned descriptor;
    // OwnedFd closes it on every path, including cancelled daemon discovery.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Send `signal` to the process a pidfd names. Unlike `kill(pid)`, this can't reach a later
/// process that reused the PID: once the named process is gone the call fails with `ESRCH`.
#[cfg(target_os = "linux")]
pub(super) fn signal_process_descriptor(
    process: std::os::fd::BorrowedFd<'_>,
    signal: nix::sys::signal::Signal,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: pidfd_send_signal takes a borrowed descriptor that outlives the call, a signal
    // number, a null siginfo pointer (the kernel then fills in a kill-like siginfo) and zero
    // flags. It reads no memory from us and returns 0 or -1 with errno.
    let result = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            signal as nix::libc::c_int,
            std::ptr::null::<nix::libc::siginfo_t>(),
            0_u32,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Exercise signal, descriptor and spawn-error policy across a real exec.
#[cfg(test)]
mod child_signal_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn child_reset_restores_ignored_dispositions_and_leaves_parent_mask() {
        const CASE: &str = "pty::child_signal_tests::child_reset_restores_ignored_dispositions_and_leaves_parent_mask";
        const FIXTURE: &str = "INFRATERNAL_CHILD_SIGNAL_FIXTURE";
        if std::env::var_os(FIXTURE).is_none() {
            assert!(
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", CASE])
                    .env(FIXTURE, "1")
                    .status()
                    .unwrap()
                    .success()
            );
            return;
        }
        // Change signal policy only in this disposable fixture process.
        let signal = nix::sys::signal::Signal::SIGHUP;
        let mut blocked = nix::sys::signal::SigSet::empty();
        blocked.add(signal);
        blocked.thread_block().unwrap();
        let ignored = nix::sys::signal::SigAction::new(
            nix::sys::signal::SigHandler::SigIgn,
            nix::sys::signal::SaFlags::empty(),
            nix::sys::signal::SigSet::empty(),
        );
        // SAFETY: fixture-local disposition with no handler pointer.
        unsafe {
            nix::sys::signal::sigaction(signal, &ignored).unwrap();
        }
        let before = nix::sys::signal::SigSet::thread_get_mask().unwrap();
        let mut child = Command::new("/bin/sh");
        child.args(["-c", "kill -HUP $$; exit 42"]);
        prepare_child(&mut child);
        let status = child.status().unwrap();
        assert_eq!(status.signal(), Some(nix::libc::SIGHUP));

        let mut attributes = nix::spawn::PosixSpawnAttr::init().unwrap();
        crate::prepare_spawn(&mut attributes).unwrap();
        let actions = nix::spawn::PosixSpawnFileActions::init().unwrap();
        let shell = CString::new("/bin/sh").unwrap();
        let flag = CString::new("-c").unwrap();
        let script = CString::new("kill -HUP $$; exit 42").unwrap();
        let environment: [&std::ffi::CStr; 0] = [];
        let pid = nix::spawn::posix_spawn(
            shell.as_c_str(),
            &actions,
            &attributes,
            &[shell.as_c_str(), flag.as_c_str(), script.as_c_str()],
            &environment,
        )
        .unwrap();
        assert_eq!(
            nix::sys::wait::waitpid(pid, None).unwrap(),
            nix::sys::wait::WaitStatus::Signaled(pid, signal, false),
        );
        assert_eq!(nix::sys::signal::SigSet::thread_get_mask().unwrap(), before);
    }
    /// Direct exec drops the control handle even when a preceding hook admits it.
    #[test]
    fn child_policy_closes_the_control_descriptor_before_direct_exec() {
        let control = File::open("/dev/null").unwrap();
        let fd = control.as_raw_fd();
        let mut child = Command::new("/bin/sh");
        child.args(["-c", "test ! -e /proc/self/fd/3"]);
        // SAFETY: create a fixture-only inherited control descriptor with only
        // dup2/fcntl before the production child policy runs.
        unsafe {
            child.pre_exec(move || {
                if nix::libc::dup2(fd, 3) == -1 || nix::libc::fcntl(3, nix::libc::F_SETFD, 0) == -1
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        prepare_helper_child(&mut child);
        assert!(
            child.status().unwrap().success(),
            "leg-B control must be closed before direct child exec"
        );
    }

    #[test]
    #[ignore = "child spawn diagnostic; run locally in a weighted scope without own build overlap"]
    fn child_signal_reset_spawn_cost_at_128_children() {
        let count = 128;
        let mut baseline = Vec::new();
        let mut reset = Vec::new();
        for round in 0..7 {
            for enabled in if round % 2 == 0 {
                [false, true]
            } else {
                [true, false]
            } {
                let start = std::time::Instant::now();
                for _ in 0..count {
                    let mut command = Command::new("/bin/true");
                    if enabled {
                        prepare_child(&mut command);
                    }
                    assert!(command.status().unwrap().success());
                }
                let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                if enabled {
                    reset.push(elapsed);
                } else {
                    baseline.push(elapsed);
                }
            }
        }
        baseline.sort_by(f64::total_cmp);
        reset.sort_by(f64::total_cmp);
        println!(
            "METRIC name=child_signal_reset_spawn n={count} rounds=7 baseline_batch_p50_ms={:.3} reset_batch_p50_ms={:.3} delta_per_child_us={:.3} delta_at_128_children_ms={:.3} idle_wakeups=0 retained_bytes_per_child=0",
            baseline[3],
            reset[3],
            (reset[3] - baseline[3]) * 1000.0 / f64::from(count),
            reset[3] - baseline[3]
        );
    }
}

#[cfg(all(test, not(feature = "host-login")))]
mod compiled_out_login_tests {
    //! Programmatic login configuration cannot activate a removed descriptor bridge.
    use super::*;
    #[test]
    fn disabled_login_refuses_worker_endpoint_before_spawning() {
        let result = Pty::spawn_with_login(
            Uid::effective().as_raw(),
            80,
            24,
            &[0; 16],
            Some(std::path::Path::new("/unavailable-login-fixture")),
            None,
            None,
            None,
        );
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Unsupported);
    }
}

#[cfg(all(test, feature = "host-login"))]
mod inherited_login_process_tests {
    //! Process pins cross exec without asking the child to inspect a protected parent's descriptors.
    use super::*;
    use std::io::Read as _;
    /// Checks that a login child's readiness descriptor still reaches the reserved socket when the
    /// process pin is passed to the same child.
    ///
    /// The pin must never replace the readiness source. The body runs in a fresh fixture process
    /// (selected by an environment marker) so that the descriptor numbers are predictable.
    /// The test's own copies are made at 10 and up, so each descriptor has exactly one owner
    /// whether fds 3 and 4 are free or held (#553).
    #[test]
    fn reserved_ready_source_survives_process_pin_transfer() {
        const FIXTURE: &str = "INFRATERNAL_READY_PIN_FIXTURE";
        if std::env::var_os(FIXTURE).is_none() {
            // Capture the fixture's output so a failure names the child's
            // message instead of only the exit status (#553, J1047).
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "pty::inherited_login_process_tests::reserved_ready_source_survives_process_pin_transfer"])
                .env(FIXTURE, "1").output().unwrap();
            assert!(
                output.status.success(),
                "ready-pin fixture failed with {}\n--- fixture stdout ---\n{}\n--- fixture stderr ---\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }
        let (parent, ready) = std::os::unix::net::UnixStream::pair().unwrap();
        // Copies take numbers from 10 up, whatever fds 3 to 9 hold. try_clone
        // would take the lowest free number, which can be 5 (the dup2 target
        // below). An owned copy overwritten there leaves two owners of one
        // descriptor, and the second close aborts with an IO-safety violation.
        let dup_from_ten = |socket: &std::os::unix::net::UnixStream| {
            let raw = fcntl(socket.as_fd(), FcntlArg::F_DUPFD_CLOEXEC(10)).unwrap();
            // SAFETY: fcntl returned a fresh descriptor that nothing else owns.
            unsafe { std::os::unix::net::UnixStream::from_raw_fd(raw) }
        };
        let parent_copy = dup_from_ten(&parent);
        let ready_copy = dup_from_ten(&ready);
        drop(parent);
        drop(ready);
        // SAFETY: every descriptor this test owns is now either a copy at 10 or
        // above or was closed above, so dup2 can only replace a number nothing
        // owns. Duplicate the ready socket onto the reserved slot 5 to reproduce
        // callback ordering with a small descriptor table. `ready` is the only
        // owner of fd 5 from here on.
        assert_ne!(unsafe { nix::libc::dup2(ready_copy.as_raw_fd(), 5) }, -1);
        let ready = unsafe { File::from_raw_fd(5) };
        // Open the process pin after reserving fd 5 so the fixture cannot
        // overwrite an owned File when it installs the readiness descriptor.
        let process = File::open("/proc/self").unwrap();
        let mut child = Command::new("/bin/sh");
        let pin = inherit_login_process(&mut child, &process).unwrap();
        child.args(["-c", "test -d \"$1\" && printf r >&4", "pin-ready"]);
        child.arg(pin);
        inherit_login_ready(&mut child, &ready).unwrap();
        // output() instead of status(): the shell's own stderr says which
        // step failed when the pin or the readiness descriptor is missing.
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "readiness source was replaced by the process pin: shell exited with {}\n--- shell stdout ---\n{}\n--- shell stderr ---\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let mut response = [0];
        (&parent_copy).read_exact(&mut response).unwrap();
        assert_eq!(&response, b"r");
    }

    #[test]
    fn child_reads_pin_with_nondumpable_parent() {
        const FIXTURE: &str = "INFRATERNAL_NON_DUMPABLE_PIN_FIXTURE";
        if std::env::var_os(FIXTURE).is_none() {
            assert!(Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "pty::inherited_login_process_tests::child_reads_pin_with_nondumpable_parent"])
                .env(FIXTURE, "1").status().unwrap().success());
            return;
        }
        nix::sys::prctl::set_dumpable(false).unwrap();
        let process = File::open("/proc/self").unwrap();
        let external = format!(
            "/proc/{}/fd/{}/stat",
            std::process::id(),
            process.as_raw_fd()
        );
        if !Uid::effective().is_root() {
            assert!(
                !Command::new("/bin/sh")
                    .args(["-c", "test -r \"$1\"", "pin-external", &external])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let mut child = Command::new("/bin/sh");
        let pin = inherit_login_process(&mut child, &process).unwrap();
        child.args(["-c", "test -r \"$1/stat\"", "pin-child"]);
        child.arg(pin);
        assert!(
            child.status().unwrap().success(),
            "child could not read its inherited process pin"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
/// Checks that spawned login shells receive only the selected locale and terminal variables.
mod child_environment_tests {
    use super::*;

    struct ChildGuard(crate::child::OwnedChild);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Read one process environment snapshot into owned pairs for bounded startup polling.
    fn read_environment(pid: u32) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let raw = std::fs::read(format!("/proc/{pid}/environ"))?;
        Ok(raw
            .split(|byte| *byte == 0)
            .filter_map(|entry| {
                let separator = entry.iter().position(|byte| *byte == b'=')?;
                Some((entry[..separator].to_vec(), entry[separator + 1..].to_vec()))
            })
            .collect())
    }

    /// Exercise the login-shell builder with the selected environment and no inherited capabilities.
    #[test]
    fn spawned_login_shell_receives_selected_environment_without_other_host_variables() {
        if !super::capability_fixture::enter(
            module_path!().to_owned()
                + "::spawned_login_shell_receives_selected_environment_without_other_host_variables",
        ) {
            return;
        }
        let expected = crate::locale::environment();
        let pty = Pty::spawn(Uid::effective().as_raw(), 80, 24).unwrap();
        let child = ChildGuard(pty.child);
        // The spawned shell can start after this test resumes; avoid treating one
        // early procfs snapshot as the shell's final environment.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let actual = loop {
            let actual = read_environment(child.0.id()).unwrap();
            let has_locale = expected.iter().all(|(name, value)| {
                let name = name.as_os_str().as_encoded_bytes();
                let value = value.as_os_str().as_encoded_bytes();
                actual
                    .iter()
                    .any(|(actual_name, actual_value)| actual_name == name && actual_value == value)
            });
            let has_terminal = actual
                .iter()
                .any(|(name, value)| name == b"TERM" && value == b"xterm-256color")
                && actual
                    .iter()
                    .any(|(name, value)| name == b"COLORTERM" && value == b"truecolor");
            if (has_locale && has_terminal) || std::time::Instant::now() >= deadline {
                break actual;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.0.id())).unwrap();
        for field in ["CapInh:", "CapAmb:", "CapEff:"] {
            if field == "CapEff:" && Uid::effective().is_root() {
                continue;
            }
            assert!(
                status.lines().any(|line| {
                    line.strip_prefix(field)
                        .is_some_and(|mask| mask.trim() == "0000000000000000")
                }),
                "the login shell must start with an empty {field} mask"
            );
        }
        for (name, value) in expected {
            let name = name.as_os_str().as_encoded_bytes();
            let value = value.as_os_str().as_encoded_bytes();
            assert!(
                actual.iter().any(|(actual_name, actual_value)| {
                    actual_name == name && actual_value == value
                }),
                "the login shell must receive the selected locale variable"
            );
        }
        assert!(
            actual
                .iter()
                .any(|(name, value)| name == b"TERM" && value == b"xterm-256color")
        );
        assert!(
            actual
                .iter()
                .any(|(name, value)| name == b"COLORTERM" && value == b"truecolor")
        );
        assert!(
            actual
                .iter()
                .any(|(name, value)| name == b"INFRATERNAL_SESSION" && !value.is_empty())
        );
        assert!(actual.iter().all(|(name, _)| {
            name.as_slice() == b"HOME"
                || name.as_slice() == b"USER"
                || name.as_slice() == b"LOGNAME"
                || name.as_slice() == b"SHELL"
                || name.as_slice() == b"TERM"
                || name.as_slice() == b"COLORTERM"
                || name.as_slice() == b"INFRATERNAL_SESSION"
                || name.as_slice() == b"PATH"
                || name.as_slice() == b"ZDOTDIR"
                || name.as_slice() == b"LANG"
                || name.starts_with(b"LC_")
        }));
    }
}

#[cfg(feature = "process-per-user")]
#[path = "pty_handoff.rs"]
pub(crate) mod handoff;

/// Literal programs bypass login-shell argument conventions; the shell path is still exported.
#[cfg(target_os = "linux")]
fn session_command(shell: &Path, readiness: bool, program: &[std::ffi::OsString]) -> Command {
    let mut command = Command::new(
        program
            .first()
            .map_or(shell.as_os_str(), std::ffi::OsString::as_os_str),
    );
    let login_name = format!(
        "-{}",
        shell.file_name().unwrap_or_default().to_string_lossy()
    );
    if readiness {
        // Wait for attachment input without invoking any login rc files.
        command.args(["-c", "read -r line; printf 'infraternal-ready\\n'"]);
    } else if program.is_empty() {
        command.arg0(login_name);
    } else {
        command.args(&program[1..]);
    }
    command
}

#[cfg(test)]
mod lifeline_tests {
    //! The shim's own handling of its launch lifeline, apart from what its shell spawn also does (#324).
    use super::*;
    use nix::fcntl::FdFlag;

    /// Whether `descriptor` is close-on-exec, read straight from the kernel.
    fn close_on_exec(descriptor: &impl std::os::fd::AsFd) -> bool {
        fcntl(descriptor, FcntlArg::F_GETFD)
            .map(FdFlag::from_bits_truncate)
            .unwrap()
            .contains(FdFlag::FD_CLOEXEC)
    }

    /// `hold_lifeline` itself marks the pipe close-on-exec. The shell spawn also masks inherited
    /// descriptors, so only a direct check shows this step: remove it and nothing else would fail.
    #[test]
    fn holding_the_lifeline_marks_it_close_on_exec() {
        let (_read, write) = nix::unistd::pipe().unwrap();
        fcntl(&write, FcntlArg::F_SETFD(FdFlag::empty())).unwrap();
        assert!(
            !close_on_exec(&write),
            "the fixture must start without close-on-exec"
        );
        hold_lifeline(write.as_raw_fd()).unwrap();
        assert!(
            close_on_exec(&write),
            "the held lifeline can still be inherited by an exec"
        );
    }

    /// Anything but an open pipe above the standard handles is refused: a shim must never run without it.
    #[test]
    fn a_descriptor_that_is_not_an_open_pipe_is_refused() {
        let file = File::open("/dev/null").unwrap();
        for descriptor in [0, 1, 2] {
            assert_eq!(
                hold_lifeline(descriptor).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "standard handle {descriptor}"
            );
        }
        assert_eq!(
            hold_lifeline(file.as_raw_fd()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "a regular file"
        );
        // A number no test opens: beyond any descriptor limit this suite uses.
        assert!(hold_lifeline(1_000_000).is_err(), "a closed descriptor");
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "proxy_child_tests.rs"]
/// Isolated descriptor-table regression cases for proxy launches.
mod proxy_child_tests;
