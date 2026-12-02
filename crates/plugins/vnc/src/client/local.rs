//! Admits only the named private Unix endpoint of the expected console process.

use super::{Client, invalid, packet::MESSAGE_TIMEOUT};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, UnixAddr, connect, getsockopt, socket, sockopt,
};
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::{
    fs::{FileTypeExt as _, MetadataExt as _},
    net::UnixStream,
};
use std::path::Path;
use std::time::{Duration, Instant};

/// Private Unix console transport. Startup uses one absolute deadline.
pub struct LocalConsole {
    /// Socket stays nonblocking both before and after admission.
    stream: UnixStream,
    /// Startup budget while the synchronous wire negotiation is in progress.
    deadline: Option<Instant>,
}

impl Client<LocalConsole> {
    /// Opens the private socket selected by the holder for an authorized console.
    ///
    /// The holder gets the expected process and user from its local console
    /// lifecycle. Connection and initial negotiation run before entering the
    /// holder loop. Subsequent reads and writes use the nonblocking socket.
    ///
    /// # Errors
    /// Refuses an untrusted path or a different process before any RFB bytes
    /// are sent. Reports socket and negotiation failures.
    pub fn connect_local(path: &Path, owner_uid: u32, console_pid: u32) -> io::Result<Self> {
        Self::connect_local_before(
            path,
            owner_uid,
            console_pid,
            Instant::now() + MESSAGE_TIMEOUT,
        )
    }

    /// Applies the caller's absolute startup deadline to all socket work.
    pub(super) fn connect_local_before(
        path: &Path,
        owner_uid: u32,
        console_pid: u32,
        deadline: Instant,
    ) -> io::Result<Self> {
        let mut client = Self::open(verified_local(path, owner_uid, console_pid, deadline)?)?;
        remaining(deadline)?;
        client.io.deadline = None;
        client.full_deadline = Some(deadline);
        client.close_transport = |io| {
            let _ = io.stream.shutdown(Shutdown::Both);
        };
        Ok(client)
    }
    /// Tests Mac account login through a private, authenticated forwarding endpoint.
    ///
    /// The holder must verify the Mac on the enclosing transport before calling
    /// this method. The local check confirms only which process owns that endpoint.
    /// The closure obtains credentials after the local endpoint and protocol checks.
    /// If the Mac offers a session choice, the selector picks an offered option
    /// or cancels with `None`. It must return within the probe's startup budget.
    /// The probe closes after the session grant and keeps only redacted geometry.
    ///
    /// # Errors
    /// Refuses unverified endpoints, expired startup, and failed login or session choice.
    #[cfg(feature = "apple-login")]
    pub fn probe_mac_login(
        path: &Path,
        owner_uid: u32,
        console_pid: u32,
        credentials: impl FnOnce()
            -> io::Result<(zeroize::Zeroizing<String>, zeroize::Zeroizing<String>)>,
        choose: impl FnOnce(super::MacSessionOffer) -> Option<super::MacSessionChoice>,
    ) -> io::Result<super::MacLogin> {
        let deadline = Instant::now() + MESSAGE_TIMEOUT;
        let mut transport = verified_local(path, owner_uid, console_pid, deadline)?;
        super::apple::login(&mut transport, credentials, choose)
    }
}

impl AsFd for Client<LocalConsole> {
    /// Exposes readiness registration while the client owns protocol reads and writes.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.io.stream.as_fd()
    }
}

/// Confirms the named owner and peer before returning a transport to a protocol parser.
fn verified_local(
    path: &Path,
    owner_uid: u32,
    console_pid: u32,
    deadline: Instant,
) -> io::Result<LocalConsole> {
    let identity = console_path(path, owner_uid)?;
    let stream = connect_before(path, deadline)?;
    if credentials(&stream)? != (owner_uid, console_pid)
        || console_path(path, owner_uid)? != identity
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(LocalConsole {
        stream,
        deadline: Some(deadline),
    })
}

/// Opens a nonblocking socket and gives connection setup the same startup budget.
fn connect_before(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    remaining(deadline)?;
    let addr = UnixAddr::new(path)?;
    #[cfg(target_os = "linux")]
    let flags = SockFlag::SOCK_CLOEXEC;
    #[cfg(target_os = "macos")]
    let flags = SockFlag::empty();
    let fd = socket(AddressFamily::Unix, SockType::Stream, flags, None)?;
    #[cfg(target_os = "macos")]
    nix::fcntl::fcntl(
        &fd,
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
    )?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(true)?;
    loop {
        remaining(deadline)?;
        match connect(stream.as_raw_fd(), &addr) {
            Ok(()) | Err(Errno::EISCONN) => return Ok(stream),
            Err(Errno::EINTR) => {}
            Err(Errno::EAGAIN) => {
                // A full Unix listen queue did not start a connection. Avoid a busy loop.
                std::thread::park_timeout(remaining(deadline)?.min(Duration::from_millis(1)));
            }
            Err(Errno::EINPROGRESS | Errno::EALREADY) => {
                wait_for(&stream, PollFlags::POLLOUT, deadline)?;
                return match stream.take_error()? {
                    Some(error) => Err(error),
                    None => Ok(stream),
                };
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Calculates the time left on the common connect, handshake and refresh budget.
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "RFB startup did not finish"))
}

/// Waits for readiness, recomputing the remaining budget after every interruption.
fn wait_for(stream: &UnixStream, flags: PollFlags, deadline: Instant) -> io::Result<()> {
    let mut watched = [PollFd::new(stream.as_fd(), flags)];
    loop {
        let timeout = PollTimeout::try_from(remaining(deadline)?.max(Duration::from_millis(1)))
            .unwrap_or(PollTimeout::MAX);
        match poll(&mut watched, timeout) {
            Ok(0) | Err(Errno::EINTR) => {}
            Ok(_) => {
                remaining(deadline)?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
}

impl LocalConsole {
    /// Runs one I/O operation under the absolute startup budget, or polls it after startup.
    fn transfer<T>(
        &self,
        flags: PollFlags,
        mut operation: impl FnMut(&UnixStream) -> io::Result<T>,
    ) -> io::Result<T> {
        let Some(deadline) = self.deadline else {
            return operation(&self.stream);
        };
        loop {
            remaining(deadline)?;
            match operation(&self.stream) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait_for(&self.stream, flags, deadline)?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }
}

impl Read for LocalConsole {
    /// Reads from the console without resetting the startup deadline.
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.transfer(PollFlags::POLLIN, |mut stream| stream.read(bytes))
    }
}

impl Write for LocalConsole {
    /// Writes to the console without resetting the startup deadline.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.transfer(PollFlags::POLLOUT, |mut stream| stream.write(bytes))
    }

    /// Unix streams have no userspace bytes to flush.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Checks the named socket and its private directory, then reads its identity.
fn console_path(path: &Path, uid: u32) -> io::Result<(u64, u64)> {
    let directory = path
        .parent()
        .ok_or_else(|| invalid("Local console needs a containing directory"))?;
    let parent = fs::symlink_metadata(directory)?;
    if !parent.is_dir()
        || parent.uid() != uid
        || parent.mode() & 0o077 != 0
        || !path.is_absolute()
        || fs::canonicalize(path)? != path
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() || metadata.uid() != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((metadata.dev(), metadata.ino()))
}

/// Reads the user and process bound to the socket by the Linux kernel.
#[cfg(target_os = "linux")]
fn credentials(stream: &UnixStream) -> io::Result<(u32, u32)> {
    let peer = getsockopt(stream, sockopt::PeerCredentials)?;
    let pid = u32::try_from(peer.pid()).map_err(|_| io::ErrorKind::PermissionDenied)?;
    Ok((peer.uid(), pid))
}

/// Reads the user and process bound to the socket by the macOS kernel.
#[cfg(target_os = "macos")]
fn credentials(stream: &UnixStream) -> io::Result<(u32, u32)> {
    let (user, _) = nix::unistd::getpeereid(stream)?;
    let token = getsockopt(stream, sockopt::LocalPeerToken)?;
    Ok((user.as_raw(), token.val[5]))
}
