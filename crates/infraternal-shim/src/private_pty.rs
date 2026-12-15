//! A pseudo-terminal that no other process of this account can open (#399, D274, J569 P1-2).
//!
//! The root upgrade types a password (on the su path, root's) to sudo, doas
//! or su through a terminal. An ordinary pseudo-terminal's `/dev/pts/N`
//! belongs to the account with mode 0620, so any other process of the
//! account can open it by path and read the line first. This module makes
//! one that only the infraternal agent and a root helper can use:
//!
//! 1. While the new terminal is still locked (nobody can open a locked
//!    terminal), its node is set to mode 000 and its change time is noted.
//! 2. The code waits until the kernel's coarse clock has moved past that
//!    time, so any later change to the node gets a later change time.
//! 3. It unlocks the terminal and opens it through the master
//!    (`TIOCGPTPEER`), which needs no path lookup and so ignores mode 000.
//! 4. It sets `TIOCEXCL`: from then on the kernel refuses every new open by
//!    a process without `CAP_SYS_ADMIN` (`EBUSY`). sudo, doas and su run as
//!    root and can still open `/dev/tty`.
//! 5. It checks that the node still has mode 000 and its noted change time.
//!
//! Between steps 3 and 4 another process of the account could only open the
//! node after giving it a mode that allows opening. That `chmod` updates the
//! change time, which no one but root can set back, so step 5 catches it and
//! the terminal is refused before anything is typed. The process holding the
//! master must itself be non-dumpable (the infraternal binary is, from
//! startup), so its descriptors can't be reached through `/proc`.
//!
//! The same holds for every process that ever holds the slave: only the
//! infraternal agent (and its own fork before exec) and the setuid elevation
//! command may. [`lead_session`] gives the child its session and controlling
//! terminal without running any helper program in between (J701 F1).
#![allow(unsafe_code)]

use std::{
    io,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
    time::Duration,
};

/// A terminal pair whose slave no other process of this account can open.
pub struct PrivateTerminal {
    /// The master side, kept by the infraternal agent.
    pub master: OwnedFd,
    /// The slave side, for the elevation command's stdin, stdout and stderr.
    pub slave: OwnedFd,
}

/// How long step 2 waits at most for the coarse clock to move (a few ticks).
const CLOCK_WAIT: Duration = Duration::from_millis(200);

/// Open a [`PrivateTerminal`].
///
/// # Errors
/// `PermissionDenied` when the node was changed while it was briefly open to
/// the account (someone tried to get in): nothing has used the terminal yet,
/// and the caller must not type to it. Other errors when the system can't
/// make a terminal.
pub fn open() -> io::Result<PrivateTerminal> {
    open_with(|_| {})
}

/// [`open`], running `window` with the node's path between unlocking and
/// making the terminal exclusive (step 3), so tests can act as an intruder.
fn open_with(window: impl FnOnce(&Path)) -> io::Result<PrivateTerminal> {
    use nix::{fcntl::OFlag, pty};
    let master = pty::posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC)?;
    pty::grantpt(&master)?;
    let name = pty::ptsname_r(&master)?;
    let path = Path::new(&name);
    // Step 1: still locked, so no one can open it while its mode changes.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))?;
    let before = std::fs::metadata(path)?;
    if before.mode() & 0o7777 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Step 2.
    wait_for_clock_after(before.ctime(), before.ctime_nsec())?;
    pty::unlockpt(&master)?;
    window(path);
    // SAFETY: the descriptor is the master just opened and still owned here;
    // into_raw_fd hands its ownership to the OwnedFd exactly once.
    let master = unsafe { OwnedFd::from_raw_fd(master.into_raw_fd()) };
    // Step 3.
    let slave = peer(&master)?;
    // Step 4.
    // SAFETY: TIOCEXCL takes no argument and changes only the terminal's
    // exclusive flag; the slave descriptor is open for the whole call.
    if unsafe { nix::libc::ioctl(slave.as_raw_fd(), nix::libc::TIOCEXCL) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // Step 5, on the descriptor, so it is the node that was noted.
    let after = std::fs::File::from(slave.try_clone()?).metadata()?;
    if after.rdev() != before.rdev()
        || after.mode() & 0o7777 != 0
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(PrivateTerminal { master, slave })
}

/// Make `command`'s child the leader of a new session whose controlling
/// terminal is its standard input, before it executes its program.
///
/// Use it for the elevation command that reads from a [`PrivateTerminal`]:
/// set the slave as the command's stdin (and stdout and stderr), call this,
/// then spawn. The program then starts already holding the terminal as its
/// controlling terminal, so sudo, doas and su can be executed directly.
///
/// Why not a helper program such as `setsid --ctty` (J701 F1, #399): any
/// ordinary program the account executes is dumpable again, and while it
/// holds the slave another process of the account could take a copy of the
/// descriptor through it (ptrace or `pidfd_getfd`), which the mode 000 node
/// and `TIOCEXCL` don't stop, since they only refuse new opens. Done here, the
/// work runs in the forked copy of the infraternal agent, which is still
/// non-dumpable, and the next program to hold the terminal is the setuid one.
///
/// Rust's `Command` installs the stdio descriptors before it runs this hook,
/// so descriptor 0 is the slave when `TIOCSCTTY` runs. The child of a fork
/// is never a process-group leader, so `setsid` can't fail with `EPERM`.
/// The new session's id is the child's pid, so killing that process group
/// still ends the whole elevation.
///
/// The hook also marks every descriptor above stdio close-on-exec (J716 B),
/// so the program starts holding only its terminal: nothing the infraternal
/// agent inherited from its launcher (a lock, a socket) lives on in root's
/// snippet and relay. It marks them instead of closing them because std's
/// own close-on-exec pipe, which reports a failed exec back to `spawn`, is
/// among them and must stay open until the exec itself.
pub fn lead_session(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    // Read here, in the parent, for the fallback in `mark_close_on_exec`.
    let limit = open_file_limit();
    // SAFETY: setsid, ioctl, close_range and fcntl are async-signal-safe
    // system calls; the hook touches no allocation, lock or other Rust state
    // of the parent (`limit` is a plain integer copied into the closure).
    unsafe {
        command.pre_exec(move || {
            if nix::libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if nix::libc::ioctl(0, nix::libc::TIOCSCTTY, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            mark_close_on_exec(limit)
        });
    }
}

/// Mark every descriptor from 3 up close-on-exec, in the forked child.
///
/// `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)` does it in one system call
/// (Linux 5.11+). Older kernels answer `ENOSYS` (no `close_range`) or
/// `EINVAL` (no flag); then each descriptor below `limit`, the hard open-file
/// limit read before the fork, is marked with `fcntl`, which is slower but
/// still allocates nothing. Descriptors at or above the limit can't have
/// been opened under it.
///
/// # Safety
/// Call only between fork and exec: it is written for that (no allocation,
/// no locks), and outside it would mark the whole process's descriptors.
unsafe fn mark_close_on_exec(limit: nix::libc::c_int) -> io::Result<()> {
    /// The first descriptor after stdin, stdout and stderr.
    const FIRST: nix::libc::c_uint = 3;
    // SAFETY: close_range takes three integers and touches only this
    // process's descriptor table.
    let marked = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_close_range,
            FIRST,
            nix::libc::c_uint::MAX,
            nix::libc::CLOSE_RANGE_CLOEXEC,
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
    for fd in 3..limit {
        // SAFETY: F_SETFD on a descriptor number changes only its flag; a
        // number that isn't open fails with EBADF, which is fine here.
        unsafe {
            nix::libc::fcntl(fd, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC);
        }
    }
    Ok(())
}

/// The kernel's default ceiling on descriptor numbers (`fs.nr_open`), used
/// when the soft limit can't be read or is unlimited.
const DEFAULT_NR_OPEN: nix::libc::c_int = 1 << 20;

/// This process's HARD limit on open descriptors, for [`mark_close_on_exec`]'s
/// fallback.
///
/// The hard limit, not the soft one (J727 P3-1): a descriptor opened while the
/// soft limit was higher than it is now can sit at or above today's soft
/// limit, and the walk must still reach it. The hard limit is the most any
/// descriptor number of this process can have been opened under.
fn open_file_limit() -> nix::libc::c_int {
    let mut limit = nix::libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit to the pointer given.
    if unsafe { nix::libc::getrlimit(nix::libc::RLIMIT_NOFILE, &raw mut limit) } == -1 {
        return DEFAULT_NR_OPEN;
    }
    descriptor_ceiling(limit)
}

/// The walk's ceiling for `limit`: its hard limit, or [`DEFAULT_NR_OPEN`] when that is unlimited or too big for a descriptor number.
fn descriptor_ceiling(limit: nix::libc::rlimit) -> nix::libc::c_int {
    nix::libc::c_int::try_from(limit.rlim_max).unwrap_or(DEFAULT_NR_OPEN)
}

/// Open the slave of `master` without a path lookup (Linux 4.13+).
fn peer(master: &OwnedFd) -> io::Result<OwnedFd> {
    let flags = nix::libc::O_RDWR | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC;
    // SAFETY: TIOCGPTPEER takes the open flags by value and returns a new
    // descriptor, which is owned exactly once below.
    let fd = unsafe { nix::libc::ioctl(master.as_raw_fd(), nix::libc::TIOCGPTPEER, flags) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this new descriptor to us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Wait until the coarse real-time clock, which the kernel uses for change
/// times, reads later than `seconds.nanoseconds`.
fn wait_for_clock_after(seconds: i64, nanoseconds: i64) -> io::Result<()> {
    let deadline = std::time::Instant::now() + CLOCK_WAIT;
    loop {
        let mut now = nix::libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes one timespec to the pointer given.
        if unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_REALTIME_COARSE, &raw mut now) } == -1
        {
            return Err(io::Error::last_os_error());
        }
        if (now.tv_sec, now.tv_nsec) > (seconds, nanoseconds) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // sleep: waiting for the coarse clock's next tick; there is no event for it.
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    //! The private terminal refuses the account and catches an intruder.
    use super::*;

    /// J727 P3-1: the fallback walk must reach descriptors opened under a higher soft limit, so it follows the hard one.
    #[test]
    fn fallback_walk_follows_the_hard_limit() {
        let limit = nix::libc::rlimit {
            rlim_cur: 1024,
            rlim_max: 4096,
        };
        assert_eq!(descriptor_ceiling(limit), 4096);
        let unlimited = nix::libc::rlimit {
            rlim_cur: 1024,
            rlim_max: nix::libc::RLIM_INFINITY,
        };
        assert_eq!(descriptor_ceiling(unlimited), DEFAULT_NR_OPEN);
    }

    /// Whether this test runs as root, which bypasses file modes.
    fn root() -> bool {
        nix::unistd::geteuid().is_root()
    }

    /// The slave's path, from the descriptor.
    fn name(terminal: &PrivateTerminal) -> std::path::PathBuf {
        std::fs::read_link(format!("/proc/self/fd/{}", terminal.slave.as_raw_fd())).unwrap()
    }

    /// The account can't open the terminal by path, even after giving the
    /// node an open mode: the terminal is exclusive.
    #[test]
    fn the_account_cannot_open_a_private_terminal() {
        use std::os::unix::fs::OpenOptionsExt as _;
        if root() {
            return;
        }
        let terminal = open().unwrap();
        let path = name(&terminal);
        let read = || {
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NOCTTY | nix::libc::O_NONBLOCK)
                .open(&path)
        };
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read().unwrap_err().raw_os_error(),
            Some(nix::libc::EBUSY),
            "an exclusive terminal admits no second opener"
        );
        // The pair itself works: what the master writes, the slave reads.
        nix::unistd::write(&terminal.master, b"x\n").unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(nix::unistd::read(&terminal.slave, &mut byte).unwrap(), 1);
    }

    /// Someone who opens the terminal in the moment before it is exclusive
    /// had to change its mode, and the terminal is refused.
    #[test]
    fn an_opener_before_the_terminal_is_exclusive_is_caught() {
        if root() {
            return;
        }
        let mut stolen = None;
        let refused = open_with(|path| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
            stolen = std::fs::OpenOptions::new().read(true).open(path).ok();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        });
        assert!(
            stolen.is_some(),
            "the intruder got in, so it must be caught"
        );
        assert_eq!(
            refused.err().map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
    }

    /// J716 B (#399, D274): the elevation command gets only its terminal.
    ///
    /// sudo, doas or su, and then root's snippet and relay, must not inherit
    /// a descriptor the infraternal agent happened to receive from whatever
    /// launched it: a leaked lock would stay held, a leaked socket stay open,
    /// for as long as the relay runs. This test leaks one on purpose (a
    /// descriptor without close-on-exec, the way a launcher leaks them),
    /// starts an ordinary program the way `elevate` starts the elevation
    /// command, and reads that program's descriptor table once it runs: it
    /// must hold exactly 0, 1 and 2, the terminal.
    #[test]
    fn the_session_leader_holds_only_its_terminal() {
        let terminal = open().unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        // SAFETY: dup returns a new descriptor (without close-on-exec), owned
        // exactly once by the OwnedFd below.
        let leaked = unsafe { nix::libc::dup(null.as_raw_fd()) };
        assert!(leaked >= 3);
        // SAFETY: just returned by dup and not owned anywhere else.
        let leaked = unsafe { OwnedFd::from_raw_fd(leaked) };
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        let mut command = std::process::Command::new(&sleep);
        command
            .arg("30")
            .stdin(terminal.slave.try_clone().unwrap())
            .stdout(terminal.slave.try_clone().unwrap())
            .stderr(terminal.slave.try_clone().unwrap());
        lead_session(&mut command);
        let mut child = command.spawn().unwrap();
        let pid = child.id();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::fs::read_link(format!("/proc/{pid}/exe")).ok().as_ref() != Some(&sleep) {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never ran sleep"
            );
            // sleep: waiting for the child to execute its program; there is no event for it.
            std::thread::sleep(Duration::from_millis(5));
        }
        // The kernel points `exe` at the new program a moment BEFORE it closes the
        // close-on-exec descriptors (std's own error pipe is one), so a single read can
        // see that pipe. A leaked descriptor never goes away, so wait for the table to
        // settle and judge the last reading.
        let read_held = || {
            let mut held: Vec<u32> = std::fs::read_dir(format!("/proc/{pid}/fd"))
                .unwrap()
                .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
                .collect();
            held.sort_unstable();
            held
        };
        let mut held = read_held();
        while held != [0, 1, 2] && std::time::Instant::now() < deadline {
            // sleep: the kernel closes the close-on-exec descriptors right after it switches `exe`; there is no event for it.
            std::thread::sleep(Duration::from_millis(5));
            held = read_held();
        }
        let _ = child.kill();
        let _ = child.wait();
        drop(leaked);
        assert_eq!(
            held,
            [0, 1, 2],
            "the elevation command inherited more than its terminal"
        );
    }

    /// #1068: both sides of the terminal, and the copies `elevate` hands to
    /// the command as its stdio, are close-on-exec.
    ///
    /// The infraternal agent is multithreaded, and any of its threads may
    /// fork and execute a program while a try holds the terminal. The child
    /// of that fork gets a copy of every descriptor; only close-on-exec keeps
    /// the terminal out of the program it runs. The flag must be there from
    /// the moment each descriptor exists (`O_CLOEXEC` on `posix_openpt` and
    /// `TIOCGPTPEER`, `F_DUPFD_CLOEXEC` in `try_clone`), never set later, or a
    /// fork in between would carry it. This test pins that each one has it.
    #[test]
    fn every_terminal_descriptor_closes_on_exec() {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};
        let terminal = open().unwrap();
        let copy = terminal.slave.try_clone().unwrap();
        for (side, fd) in [
            ("master", &terminal.master),
            ("slave", &terminal.slave),
            ("slave copy", &copy),
        ] {
            let flags = FdFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFD).unwrap());
            assert!(
                flags.contains(FdFlag::FD_CLOEXEC),
                "the terminal's {side} would outlive an exec"
            );
        }
    }

    /// Without the mode change no one gets in at all in that moment.
    #[test]
    fn a_locked_down_node_admits_no_opener_before_it_is_exclusive() {
        if root() {
            return;
        }
        let mut opened = None;
        let terminal = open_with(|path| {
            opened = Some(
                std::fs::OpenOptions::new()
                    .read(true)
                    .open(path)
                    .map(|_| ()),
            );
        })
        .unwrap();
        assert_eq!(
            opened.unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(terminal);
    }
}
