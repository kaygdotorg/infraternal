//! Listening sockets handed to the server by the service manager at start
//! (socket activation, D436, #892).
//!
//! An unprivileged server cannot bind ports below 1024 itself. The service
//! manager binds them as root through one `.socket` unit per socket, then
//! starts the server with the sockets already open on descriptors `3..3+n`.
//! It describes them in three environment variables:
//!
//! - `LISTEN_PID`: the process the sockets are meant for. Any other process,
//!   such as a child that merely inherited the environment, ignores them.
//! - `LISTEN_FDS`: how many descriptors, starting at 3.
//! - `LISTEN_FDNAMES`: one name per descriptor, separated by `:`, from each
//!   unit's `FileDescriptorName=`.
//!
//! [`adopt`] reads those variables once, takes ownership of the descriptors,
//! marks them close-on-exec so no program the server starts inherits a
//! listener, and removes the variables. It accepts only the names of
//! [`Name`]; anything else fails closed. Each descriptor is then claimed by
//! [`ListenFds::take`] (or [`ListenFds::take_optional`] for the relay's
//! socket, which the server can do without), which checks that it really is the socket the
//! server's configuration asks for: the address family, the socket type,
//! listening state for stream sockets, and the bound address. A socket bound
//! with `FreeBind=yes` reports its configured address even before that address
//! exists on the device, so the same check holds for it.
//!
//! Without the variables the set is empty and the server binds its own
//! sockets as before (development, user scope, tests). Setting
//! [`ACTIVATED_ENV`] to `1` in the unit turns a missing socket into an error
//! instead, so a broken socket unit never silently falls back to a bind the
//! unprivileged server cannot make.
//!
//! The descriptor and environment work below is the only `unsafe` here. Each
//! block names the invariant it relies on (D40).

#![allow(unsafe_code)]

use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};

use nix::libc;

/// The first descriptor the service manager uses for passed sockets. 0, 1 and
/// 2 stay standard input, output and error.
pub const FIRST_FD: RawFd = 3;

/// The variable naming the process the passed sockets are meant for.
pub const PID_ENV: &str = "LISTEN_PID";

/// The variable holding the number of passed sockets.
pub const FDS_ENV: &str = "LISTEN_FDS";

/// The variable holding the `:`-separated names of the passed sockets.
pub const NAMES_ENV: &str = "LISTEN_FDNAMES";

/// Set to `1` by the server's unit when it is socket-activated. A socket the
/// server needs but did not receive is then an error, never a fresh bind.
/// [`adopt`] reads it but leaves it in place: it describes the unit, and a
/// warm restart into a new image must see it too.
pub const ACTIVATED_ENV: &str = "INFRATERNAL_SOCKET_ACTIVATED";

/// The most descriptors [`adopt`] accepts. The server uses four; the bound
/// keeps a corrupt `LISTEN_FDS` from making it walk the descriptor table.
const MAX_FDS: usize = 16;

/// The sockets the server knows by name. Each one is a unit's
/// `FileDescriptorName=`, so the strings in [`Name::as_str`] are part of the
/// installed unit files and must not change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Name {
    /// The web and API listener, `--listen` (a TCP listening socket).
    Https,
    /// The remote listener's TCP side, `--remote-listen` (a TCP listening
    /// socket).
    RemoteTcp,
    /// The remote listener's QUIC side, the same address as
    /// [`Name::RemoteTcp`] (a UDP socket).
    RemoteUdp,
    /// The relay's UDP port, `0.0.0.0:<relay port>` (a UDP socket, #892
    /// plan r8). The server never reads it: it keeps a copy and hands one to
    /// each embedded infraternal agent it starts, which runs the relay. It is
    /// optional even under socket activation, so claim it with
    /// [`ListenFds::take_optional`].
    RelayUdp,
}

impl Name {
    /// Every known name, in the order the units are usually listed.
    pub const ALL: [Self; 4] = [
        Self::Https,
        Self::RemoteTcp,
        Self::RemoteUdp,
        Self::RelayUdp,
    ];

    /// The name as written in `FileDescriptorName=` and `LISTEN_FDNAMES`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::RemoteTcp => "remote-tcp",
            Self::RemoteUdp => "remote-udp",
            Self::RelayUdp => "relay-udp",
        }
    }

    /// The kind of socket this name must be.
    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::Https | Self::RemoteTcp => Kind::Stream,
            Self::RemoteUdp | Self::RelayUdp => Kind::Datagram,
        }
    }

    /// Read a name from `LISTEN_FDNAMES`; `None` for one the server does not
    /// know.
    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|name| name.as_str() == text)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The socket type a passed descriptor must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A listening TCP socket (`SOCK_STREAM`, `SO_ACCEPTCONN` set).
    Stream,
    /// A bound UDP socket (`SOCK_DGRAM`). Datagram sockets never listen, so
    /// `SO_ACCEPTCONN` is not checked for them.
    Datagram,
}

impl Kind {
    /// The `SO_TYPE` value this kind must report.
    const fn socket_type(self) -> libc::c_int {
        match self {
            Self::Stream => libc::SOCK_STREAM,
            Self::Datagram => libc::SOCK_DGRAM,
        }
    }
}

/// Why passed sockets were refused. The text names the socket and the unit
/// setting to look at; it never contains secrets.
#[derive(Debug)]
pub enum Error {
    /// A `LISTEN_*` variable is not a valid number; the payload names it.
    Malformed(&'static str),
    /// `LISTEN_FDS` is larger than any configuration this server uses.
    TooMany(usize),
    /// `LISTEN_FDNAMES` does not hold exactly one name per descriptor.
    NameCount {
        /// The number from `LISTEN_FDS`.
        fds: usize,
        /// The number of names in `LISTEN_FDNAMES`.
        names: usize,
    },
    /// A passed socket carries a name the server does not know.
    UnknownName(String),
    /// Two passed sockets carry the same name.
    DuplicateName(Name),
    /// A descriptor the service manager announced is not open, or could not
    /// be marked close-on-exec.
    Descriptor {
        /// The descriptor number.
        fd: RawFd,
        /// What the kernel said.
        source: io::Error,
    },
    /// A descriptor the service manager announced is not a socket.
    NotSocket(RawFd),
    /// A socket's properties could not be read.
    Query {
        /// The socket.
        name: Name,
        /// What the kernel said.
        source: io::Error,
    },
    /// A socket has another address family than the configured address.
    WrongFamily(Name),
    /// A socket has another type than its name requires.
    WrongType {
        /// The socket.
        name: Name,
        /// The type it must have.
        expected: Kind,
    },
    /// A stream socket was passed without `listen()` having been called.
    NotListening(Name),
    /// A socket is bound to another address than the configuration names.
    WrongAddress {
        /// The socket.
        name: Name,
        /// The address from the server's configuration.
        expected: SocketAddr,
        /// The address the socket is bound to.
        actual: SocketAddr,
    },
    /// The unit says the server is socket-activated, but this socket was not
    /// passed.
    Missing(Name),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(variable) => write!(formatter, "{variable} is not a valid number"),
            Self::TooMany(count) => write!(
                formatter,
                "the service manager passed {count} sockets; at most {MAX_FDS} are accepted"
            ),
            Self::NameCount { fds, names } => write!(
                formatter,
                "the service manager passed {fds} sockets but {names} names; give every socket \
                 unit a FileDescriptorName="
            ),
            Self::UnknownName(name) => write!(
                formatter,
                "the service manager passed a socket named \"{name}\"; the server knows only \
                 \"https\", \"remote-tcp\", \"remote-udp\" and \"relay-udp\""
            ),
            Self::DuplicateName(name) => write!(
                formatter,
                "the service manager passed two sockets named \"{name}\""
            ),
            Self::Descriptor { fd, source } => write!(
                formatter,
                "passed descriptor {fd} could not be adopted: {source}"
            ),
            Self::NotSocket(fd) => write!(formatter, "passed descriptor {fd} is not a socket"),
            Self::Query { name, source } => write!(
                formatter,
                "the passed \"{name}\" socket could not be inspected: {source}"
            ),
            Self::WrongFamily(name) => write!(
                formatter,
                "the passed \"{name}\" socket has another address family than the configured \
                 address"
            ),
            Self::WrongType { name, expected } => {
                let expected = match expected {
                    Kind::Stream => "a TCP (ListenStream=)",
                    Kind::Datagram => "a UDP (ListenDatagram=)",
                };
                write!(
                    formatter,
                    "the passed \"{name}\" socket must be {expected} socket"
                )
            }
            Self::NotListening(name) => {
                write!(formatter, "the passed \"{name}\" socket is not listening")
            }
            Self::WrongAddress {
                name,
                expected,
                actual,
            } => write!(
                formatter,
                "the passed \"{name}\" socket is bound to {actual}, but the server is configured \
                 for {expected}; make the socket unit and the server options name the same address"
            ),
            Self::Missing(name) => write!(
                formatter,
                "{ACTIVATED_ENV}=1 is set but the service manager passed no \"{name}\" socket; \
                 check that infraternal-server-{name}.socket is enabled and started"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Descriptor { source, .. } | Self::Query { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The sockets passed to this process, each still waiting to be claimed by
/// [`ListenFds::take`]. Dropping the set closes every unclaimed socket.
///
/// Get one from [`adopt`] at startup, or build one from sockets the caller
/// already owns with [`ListenFds::from_fds`].
#[derive(Debug, Default)]
pub struct ListenFds {
    /// The unclaimed sockets, at most one per name.
    fds: Vec<(Name, OwnedFd)>,
    /// Whether [`ACTIVATED_ENV`] was `1`: a socket that was not passed is then
    /// an error in [`ListenFds::take`].
    required: bool,
}

impl ListenFds {
    /// Build a set from sockets the caller already owns, for example a test
    /// that binds its own listener. `required` has the meaning of
    /// [`ACTIVATED_ENV`].
    ///
    /// # Errors
    /// Refuses two sockets with the same name.
    pub fn from_fds(
        fds: impl IntoIterator<Item = (Name, OwnedFd)>,
        required: bool,
    ) -> Result<Self, Error> {
        let mut set = Self {
            fds: Vec::new(),
            required,
        };
        for (name, fd) in fds {
            set.insert(name, fd)?;
        }
        Ok(set)
    }

    /// Whether the unit marked the server as socket-activated
    /// ([`ACTIVATED_ENV`] was `1`).
    #[must_use]
    pub const fn required(&self) -> bool {
        self.required
    }

    /// Whether no socket is waiting to be claimed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fds.is_empty()
    }

    /// The names of the sockets not claimed yet.
    pub fn names(&self) -> impl Iterator<Item = Name> + '_ {
        self.fds.iter().map(|(name, _)| *name)
    }

    /// Remove and return every socket not claimed yet, by name, unchecked.
    /// The warm restart uses it to pass them on to the next image, which
    /// checks them when it claims them.
    pub fn drain(&mut self) -> Vec<(Name, OwnedFd)> {
        std::mem::take(&mut self.fds)
    }

    /// Claim the socket called `name` for the configured address `expected`.
    ///
    /// Returns `Ok(None)` when it was not passed and the server is not
    /// socket-activated: the caller then binds `expected` itself. A passed
    /// socket is checked before it is returned. Its family must match
    /// `expected`, its type must be [`Name::kind`], a stream socket must be
    /// listening, and it must be bound to `expected`. Port 0 in `expected`
    /// accepts any port. Each name can be claimed once.
    ///
    /// # Errors
    /// [`Error::Missing`] when the server is socket-activated and the socket
    /// was not passed. A refusal from the checks above; the socket is then
    /// closed.
    pub fn take(&mut self, name: Name, expected: SocketAddr) -> Result<Option<OwnedFd>, Error> {
        let Some(index) = self.fds.iter().position(|(held, _)| *held == name) else {
            return if self.required {
                Err(Error::Missing(name))
            } else {
                Ok(None)
            };
        };
        let (_, fd) = self.fds.swap_remove(index);
        validate(name, fd, expected).map(Some)
    }

    /// Claim a socket the server can do without, such as
    /// [`Name::RelayUdp`] (#892 plan r9).
    ///
    /// Like [`ListenFds::take`], except that a socket that was not passed is
    /// `Ok(None)` even when the server is socket-activated. The caller then
    /// goes without it and never binds it itself: the relay stays off and says
    /// why, and the server still starts. A passed socket gets the same checks
    /// as in [`ListenFds::take`].
    ///
    /// # Errors
    /// A refusal from the checks; the socket is then closed and the server
    /// fails closed, because a socket unit that names the wrong address is a
    /// broken install, not a missing one.
    pub fn take_optional(
        &mut self,
        name: Name,
        expected: SocketAddr,
    ) -> Result<Option<OwnedFd>, Error> {
        let Some(index) = self.fds.iter().position(|(held, _)| *held == name) else {
            return Ok(None);
        };
        let (_, fd) = self.fds.swap_remove(index);
        validate(name, fd, expected).map(Some)
    }

    /// Add one socket, refusing a second one with the same name.
    fn insert(&mut self, name: Name, fd: OwnedFd) -> Result<(), Error> {
        if self.fds.iter().any(|(held, _)| *held == name) {
            return Err(Error::DuplicateName(name));
        }
        self.fds.push((name, fd));
        Ok(())
    }
}

/// Adopt the sockets the service manager passed to this process.
///
/// Call it once, first thing in `main`, **while the process is still
/// single-threaded**: it removes `LISTEN_PID`, `LISTEN_FDS` and
/// `LISTEN_FDNAMES` from the environment, and changing the environment while
/// another thread may read it is undefined behaviour. Calling it early also
/// means no file this process opens can have taken one of the descriptor
/// numbers first.
///
/// The variables are removed in every case, so no program this process starts
/// sees them. When they are absent, or `LISTEN_PID` names another process, the
/// returned set is empty (still [`ListenFds::required`] if [`ACTIVATED_ENV`]
/// is `1`). Otherwise every descriptor `3..3+LISTEN_FDS` is checked to be an
/// open socket and marked close-on-exec, and is filed under its name.
///
/// # Errors
/// Fails closed on a malformed number, more than 16 descriptors, a name count
/// that does not match, an unknown or repeated name, or a descriptor that is
/// not an open socket. Descriptors adopted before the failure are closed.
pub fn adopt() -> Result<ListenFds, Error> {
    let required = std::env::var_os(ACTIVATED_ENV).is_some_and(|value| value == "1");
    let pid = std::env::var_os(PID_ENV);
    let count = std::env::var_os(FDS_ENV);
    let names = std::env::var_os(NAMES_ENV);
    for variable in [PID_ENV, FDS_ENV, NAMES_ENV] {
        // SAFETY: the caller runs this while the process is single-threaded
        // (the contract above, kept by `main`), so no other thread reads or
        // writes the environment while it changes.
        unsafe { std::env::remove_var(variable) };
    }
    let empty = ListenFds {
        fds: Vec::new(),
        required,
    };
    let (Some(pid), Some(count)) = (pid, count) else {
        return Ok(empty);
    };
    let pid = number(&pid, PID_ENV)?;
    if pid != u64::from(std::process::id()) {
        // Meant for another process: this one only inherited the variables.
        return Ok(empty);
    }
    let count = usize::try_from(number(&count, FDS_ENV)?).map_err(|_| Error::Malformed(FDS_ENV))?;
    if count == 0 {
        return Ok(empty);
    }
    if count > MAX_FDS {
        return Err(Error::TooMany(count));
    }
    // Claim every announced descriptor before looking at the names, so each
    // one is close-on-exec even when the names turn out to be wrong.
    let mut claimed = Vec::with_capacity(count);
    for offset in 0..count {
        // `offset` is below MAX_FDS, so it always fits a descriptor number.
        let fd = FIRST_FD + RawFd::try_from(offset).map_err(|_| Error::TooMany(count))?;
        claimed.push(claim(fd)?);
    }
    let names = names
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
        .map_or_default(|names| names.split(':').collect::<Vec<_>>());
    if names.len() != count {
        return Err(Error::NameCount {
            fds: count,
            names: names.len(),
        });
    }
    let mut set = empty;
    for (text, fd) in names.into_iter().zip(claimed) {
        let name = Name::parse(text).ok_or_else(|| Error::UnknownName(text.to_owned()))?;
        set.insert(name, fd)?;
    }
    Ok(set)
}

/// Parse a `LISTEN_*` number, naming the variable on failure.
fn number(value: &std::ffi::OsStr, variable: &'static str) -> Result<u64, Error> {
    value
        .to_str()
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or(Error::Malformed(variable))
}

/// Take ownership of one announced descriptor after proving it is an open
/// socket, and mark it close-on-exec.
fn claim(fd: RawFd) -> Result<OwnedFd, Error> {
    // SAFETY: F_GETFD only reads the descriptor's flags; on a closed number it
    // fails with EBADF and touches nothing.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return Err(Error::Descriptor {
            fd,
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: `stat` is plain data, so all-zero bytes are a valid value; fstat
    // fills it for the open descriptor checked above and keeps no pointer.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above, the pointer is to a live, writable `stat`.
    if unsafe { libc::fstat(fd, &raw mut status) } == -1 {
        return Err(Error::Descriptor {
            fd,
            source: io::Error::last_os_error(),
        });
    }
    if (status.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(Error::NotSocket(fd));
    }
    // SAFETY: the descriptor is open (F_GETFD above) and is a socket the
    // service manager passed for this process alone (LISTEN_PID matched).
    // `adopt` runs before this process opens anything else and claims each
    // number once, so no other owner of it exists in this process.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: F_SETFD on a descriptor we own only changes its flags.
    if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(Error::Descriptor {
            fd,
            source: io::Error::last_os_error(),
        });
    }
    Ok(owned)
}

/// Read one integer `SOL_SOCKET` option of a socket.
fn socket_option(fd: &OwnedFd, option: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length =
        libc::socklen_t::try_from(std::mem::size_of_val(&value)).map_err(io::Error::other)?;
    // SAFETY: the socket is owned and open, and the integer and its length
    // stay live and initialized for this synchronous call; the kernel keeps
    // no pointer.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

/// Check that `fd` is the socket `name` should be, bound to `expected`, and
/// hand it back. The socket is closed when a check fails.
fn validate(name: Name, fd: OwnedFd, expected: SocketAddr) -> Result<OwnedFd, Error> {
    let query = |source: io::Error| Error::Query { name, source };
    // `SO_DOMAIN` is Linux's; elsewhere the bound-address check below covers
    // the family on its own.
    #[cfg(target_os = "linux")]
    {
        let family = if expected.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        if socket_option(&fd, libc::SO_DOMAIN).map_err(query)? != family {
            return Err(Error::WrongFamily(name));
        }
    }
    let kind = name.kind();
    if socket_option(&fd, libc::SO_TYPE).map_err(query)? != kind.socket_type() {
        return Err(Error::WrongType {
            name,
            expected: kind,
        });
    }
    // A datagram socket never listens, so the check applies to stream
    // sockets only (plan-r4 G10).
    if kind == Kind::Stream && socket_option(&fd, libc::SO_ACCEPTCONN).map_err(query)? == 0 {
        return Err(Error::NotListening(name));
    }
    // The standard library's wrappers read the bound address safely; the
    // descriptor goes back to an `OwnedFd` unchanged afterwards.
    let (actual, fd) = match kind {
        Kind::Stream => {
            let socket = TcpListener::from(fd);
            (socket.local_addr(), OwnedFd::from(socket))
        }
        Kind::Datagram => {
            let socket = UdpSocket::from(fd);
            (socket.local_addr(), OwnedFd::from(socket))
        }
    };
    let actual = actual.map_err(query)?;
    if actual.is_ipv4() != expected.is_ipv4() {
        return Err(Error::WrongFamily(name));
    }
    if actual.ip() != expected.ip() || (expected.port() != 0 && actual.port() != expected.port()) {
        return Err(Error::WrongAddress {
            name,
            expected,
            actual,
        });
    }
    Ok(fd)
}

/// Replace this process with `image`, handing `listeners` to the new image the
/// way the service manager handed them to this one (D436, #892).
///
/// This is the warm restart of a socket-activated server. The new image runs
/// in the same process, so it can adopt the very same listening sockets with
/// [`adopt`]: nothing is rebound, and no connection waiting in a socket's
/// queue is lost. `listeners` are the server's own copies of the sockets it
/// adopted at start; `argv` and `environment` are the new image's arguments
/// and environment.
///
/// The steps, in order:
///
/// 1. Copy `image` and every listener to a descriptor at or above `3+n`
///    (close-on-exec), so none of them sits where a listener is about to go.
/// 2. Set aside whatever already occupies `3..3+n` the same way, so a failed
///    exec can put it back.
/// 3. Place the listeners on `3..3+n` in [`Name::ALL`] order. These are the
///    only descriptors with close-on-exec cleared; every other descriptor the
///    caller opened keeps its flag and closes at the exec.
/// 4. Run `fexecve` with `LISTEN_PID` (this process, which the exec keeps),
///    `LISTEN_FDS` and `LISTEN_FDNAMES` added to `environment`, replacing any
///    stale copies. The process environment itself is never changed, so this
///    is sound with other threads still running.
///
/// Only returns when something failed, with the reason. By then `3..3+n` hold
/// exactly what they held before the call (a slot that was free is closed
/// again), and the caller's listeners and image are untouched, so it can try
/// another image with the same sockets or keep serving them in this process.
///
/// Other threads must not open or close descriptors while this runs: a file
/// one of them opened onto a free slot between steps 2 and 3 would be closed
/// by step 3. The server calls it after its runtime has shut down.
///
/// The error is `InvalidInput` for two listeners with the same name or more
/// than 16 of them; otherwise it is what the kernel said.
#[cfg(target_os = "linux")]
#[must_use]
pub fn exec_with_listeners(
    image: std::os::fd::BorrowedFd<'_>,
    argv: &[std::ffi::CString],
    environment: &[std::ffi::CString],
    listeners: &[(Name, std::os::fd::BorrowedFd<'_>)],
) -> io::Error {
    let mut ordered = listeners.to_vec();
    ordered.sort_by_key(|(name, _)| Name::ALL.iter().position(|known| known == name));
    if ordered.len() > MAX_FDS || ordered.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return io::ErrorKind::InvalidInput.into();
    }
    // At most MAX_FDS, so the conversion cannot fail.
    let Ok(count) = RawFd::try_from(ordered.len()) else {
        return io::ErrorKind::InvalidInput.into();
    };
    let floor = FIRST_FD + count;
    let image = match duplicate_above(image.as_raw_fd(), floor) {
        Ok(image) => image,
        Err(error) => return error,
    };
    let sockets = match ordered
        .iter()
        .map(|(_, fd)| duplicate_above(fd.as_raw_fd(), floor))
        .collect::<io::Result<Vec<_>>>()
    {
        Ok(sockets) => sockets,
        Err(error) => return error,
    };
    let slots = match SetAside::take(floor) {
        Ok(slots) => slots,
        Err(error) => return error,
    };
    let mut placed = Ok(());
    for (target, socket) in (FIRST_FD..floor).zip(&sockets) {
        // SAFETY: both numbers are open: `socket` is our own copy and
        // `target` is a slot whose previous occupant `SetAside` copied away
        // (or a free number). dup2 makes `target` a second descriptor of the
        // listener with close-on-exec clear, which is the hand-over itself.
        // `SetAside::restore` gives every slot back if the exec fails.
        if unsafe { libc::dup2(socket.as_raw_fd(), target) } == -1 {
            placed = Err(io::Error::last_os_error());
            break;
        }
    }
    let error = match placed {
        Ok(()) => {
            let names = ordered
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(":");
            match listen_environment(environment, std::process::id(), ordered.len(), &names) {
                Ok(environment) => {
                    // fexecve only ever returns an error.
                    let Err(errno) = nix::unistd::fexecve(&image, argv, &environment);
                    io::Error::from(errno)
                }
                Err(error) => error,
            }
        }
        Err(error) => error,
    };
    slots.restore();
    // `image` and `sockets` are this call's own copies; dropping them closes
    // only those copies.
    drop((image, sockets));
    error
}

/// The exec environment for [`exec_with_listeners`]: `environment` without
/// any `LISTEN_*` entry it may carry, then the three variables describing the
/// passed sockets.
#[cfg(target_os = "linux")]
fn listen_environment(
    environment: &[std::ffi::CString],
    pid: u32,
    count: usize,
    names: &str,
) -> io::Result<Vec<std::ffi::CString>> {
    let stale = |entry: &&std::ffi::CString| {
        [PID_ENV, FDS_ENV, NAMES_ENV].iter().any(|variable| {
            entry
                .as_bytes()
                .strip_prefix(variable.as_bytes())
                .is_some_and(|rest| rest.first() == Some(&b'='))
        })
    };
    let added = [
        format!("{PID_ENV}={pid}"),
        format!("{FDS_ENV}={count}"),
        format!("{NAMES_ENV}={names}"),
    ];
    let mut result = environment
        .iter()
        .filter(|entry| !stale(entry))
        .cloned()
        .collect::<Vec<_>>();
    for entry in added {
        result.push(std::ffi::CString::new(entry).map_err(|_| io::ErrorKind::InvalidInput)?);
    }
    Ok(result)
}

/// A close-on-exec copy of `fd` at the lowest free number at or above
/// `floor`, owned by the caller.
#[cfg(target_os = "linux")]
fn duplicate_above(fd: RawFd, floor: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC only reads `fd` and creates a new descriptor;
    // on a closed number it fails with EBADF and creates nothing.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, floor) };
    if copy == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just created `copy` for this call, so nothing else
    // in the process owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// What occupied the descriptors `3..floor` before [`exec_with_listeners`]
/// placed the listeners there, so a failed exec can put it back.
#[cfg(target_os = "linux")]
struct SetAside {
    /// One entry per slot from 3 up: a copy of its old occupant with that
    /// occupant's descriptor flags, or `None` for a slot that was free.
    slots: Vec<Option<(OwnedFd, libc::c_int)>>,
}

#[cfg(target_os = "linux")]
impl SetAside {
    /// Copy every open descriptor in `3..floor` to `floor` or above.
    fn take(floor: RawFd) -> io::Result<Self> {
        let mut slots = Vec::new();
        for slot in FIRST_FD..floor {
            // SAFETY: F_GETFD only reads the flags; a free number fails with
            // EBADF and touches nothing.
            let flags = unsafe { libc::fcntl(slot, libc::F_GETFD) };
            if flags == -1 {
                slots.push(None);
                continue;
            }
            slots.push(Some((duplicate_above(slot, floor)?, flags)));
        }
        Ok(Self { slots })
    }

    /// Put every slot back as it was: the old occupant with its old flags, or
    /// closed when it was free. Best effort: this runs on a path that is
    /// already reporting a failed exec, so a further error is not reported.
    fn restore(self) {
        for (slot, saved) in (FIRST_FD..).zip(self.slots) {
            match saved {
                Some((copy, flags)) => {
                    // SAFETY: both numbers are open (`copy` is ours, `slot`
                    // holds a listener this call placed). dup2 gives `slot`
                    // back its old open file; whoever owned that number owns
                    // it again, exactly as before the call.
                    if unsafe { libc::dup2(copy.as_raw_fd(), slot) } != -1 {
                        // SAFETY: F_SETFD on the slot only restores its flags
                        // (dup2 cleared close-on-exec).
                        unsafe { libc::fcntl(slot, libc::F_SETFD, flags) };
                    }
                }
                None => {
                    // SAFETY: the slot was free before the call, so anything
                    // on it now is a listener copy this call placed and
                    // nobody else owns. Closing a still-free number is
                    // harmless (EBADF).
                    unsafe { libc::close(slot) };
                }
            }
        }
    }
}
