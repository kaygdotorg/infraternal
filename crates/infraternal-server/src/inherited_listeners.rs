//! Listening sockets the server receives already bound instead of binding
//! them itself (socket activation, D436, #892).
//!
//! `main` adopts them with `infraternal_shim::listen_fds::adopt` before any
//! thread exists and wraps the set in an [`InheritedListeners`], which travels
//! in [`crate::ServerConfig::inherited`]. Each bind site asks it first:
//!
//! - the web and API listener (`--listen`) takes `https`;
//! - the remote listener (`--remote-listen`) takes `remote-tcp` and
//!   `remote-udp` together. On a first run, before the server has a CA, the
//!   pair is claimed at startup all the same and parked in the first-run
//!   bootstrap (`ca_bootstrap::BootstrapRuntime`), which starts the listener
//!   on it once the CA exists;
//! - the relay's `relay-udp` socket is claimed for the embedded infraternal
//!   agent, which runs the relay (#892 plan r8). The server never reads or
//!   writes it; it hands a duplicate to each infraternal agent it starts. It
//!   is optional: a missing one leaves the relay off, never the server.
//!
//! A socket that was not passed means "bind as before", unless the unit set
//! `INFRATERNAL_SOCKET_ACTIVATED=1`: then it is a startup error, because an
//! unprivileged server could not make that bind anyway and a silent fallback
//! would hide a broken socket unit. Every passed socket is checked against
//! the configured address before it is used (see the shim module).
//!
//! Every socket a bind site claims is also copied once and the copy kept
//! here, outside the runtime. The runtime closes its own descriptor when it
//! shuts down for a warm restart; [`InheritedListeners::for_restart`] then hands the
//! copies to the restart, which passes them on to the new image
//! (`listen_fds::exec_with_listeners`). The copies are close-on-exec, so no
//! other program the server starts ever inherits a listener.

use infraternal_shim::listen_fds::{self, ListenFds, Name};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};

/// The adopted sockets, shared by the clones of a [`crate::ServerConfig`].
/// Each socket can be claimed once; a later claim of the same name sees it as
/// not passed.
///
/// The default holds no socket and is not socket-activated, so every bind
/// site binds as before. Build one from `listen_fds::adopt()` with
/// [`InheritedListeners::new`].
#[derive(Clone, Debug, Default)]
pub struct InheritedListeners(Arc<Mutex<Held>>);

/// What [`InheritedListeners`] holds behind its lock.
#[derive(Debug, Default)]
struct Held {
    /// The sockets no bind site has claimed yet.
    unclaimed: ListenFds,
    /// A copy of every claimed socket, by name, for the warm restart.
    kept: Vec<(Name, OwnedFd)>,
}

/// The remote listener's two sockets, TCP and UDP on the same address.
#[cfg(feature = "remote")]
pub(crate) struct InheritedRemote {
    /// The TCP fallback listener (`remote-tcp`).
    pub(crate) tcp: std::net::TcpListener,
    /// The QUIC socket (`remote-udp`).
    pub(crate) udp: std::net::UdpSocket,
}

#[cfg(feature = "remote")]
impl InheritedRemote {
    /// A second handle on the same two sockets (`dup`), not a new bind.
    ///
    /// First-run bootstrap starts its listener on a clone and keeps the
    /// original until that start succeeds, so a failed start leaves the
    /// passed sockets in place for the next try instead of closing them.
    /// Both handles share one socket: options such as non-blocking mode set
    /// on one apply to the other.
    ///
    /// # Errors
    /// The process is out of file descriptors.
    pub(crate) fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            tcp: self.tcp.try_clone()?,
            udp: self.udp.try_clone()?,
        })
    }
}

impl InheritedListeners {
    /// Share `set` with every bind site of this server.
    #[must_use]
    pub fn new(set: ListenFds) -> Self {
        Self(Arc::new(Mutex::new(Held {
            unclaimed: set,
            kept: Vec::new(),
        })))
    }

    /// Whether the service manager passed the relay's `relay-udp` socket and
    /// no one has claimed it yet. The start-up warning about a relay without
    /// its socket unit asks this before the socket is claimed (#892 plan r8).
    #[must_use]
    pub fn has_relay_socket(&self) -> bool {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.unclaimed.names().any(|name| name == Name::RelayUdp)
    }

    /// Whether the unit marked the server socket-activated
    /// (`INFRATERNAL_SOCKET_ACTIVATED=1`).
    #[must_use]
    pub fn activated(&self) -> bool {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.unclaimed.required()
    }

    /// Hand over every passed socket this server holds, by name, for a warm
    /// restart into a new image (D436, #892): the copy of each claimed socket
    /// and any socket no bind site claimed. The set is empty afterwards.
    /// Empty when the server bound its own sockets.
    #[must_use]
    pub fn for_restart(&self) -> Vec<(Name, OwnedFd)> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut all = std::mem::take(&mut held.kept);
        all.extend(held.unclaimed.drain());
        all
    }

    /// Claim one socket for `expected`, or `None` to bind as before. A copy of
    /// a claimed socket stays here for [`InheritedListeners::for_restart`].
    fn take(&self, name: Name, expected: SocketAddr) -> Result<Option<OwnedFd>, listen_fds::Error> {
        self.claim(name, expected, false)
    }

    /// Claim one socket for `expected`, keeping a copy for the warm restart.
    /// `optional` uses [`ListenFds::take_optional`], so a missing socket is
    /// `None` even when socket-activated.
    fn claim(
        &self,
        name: Name,
        expected: SocketAddr,
        optional: bool,
    ) -> Result<Option<OwnedFd>, listen_fds::Error> {
        // A panic while the lock was held cannot leave the set half-changed:
        // `take` removes an entry in one step, and the copy is pushed after.
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let claimed = if optional {
            held.unclaimed.take_optional(name, expected)?
        } else {
            held.unclaimed.take(name, expected)?
        };
        let Some(fd) = claimed else {
            return Ok(None);
        };
        // `try_clone` makes a close-on-exec copy (`F_DUPFD_CLOEXEC`).
        let copy = fd
            .try_clone()
            .map_err(|source| listen_fds::Error::Query { name, source })?;
        held.kept.push((name, copy));
        Ok(Some(fd))
    }

    /// The `https` socket for the `--listen` address, or `None` to bind it.
    ///
    /// # Errors
    /// A refused socket, or one that is missing while socket-activated.
    pub(crate) fn https(
        &self,
        expected: SocketAddr,
    ) -> Result<Option<std::net::TcpListener>, listen_fds::Error> {
        Ok(self
            .take(Name::Https, expected)?
            .map(std::net::TcpListener::from))
    }

    /// The `relay-udp` socket for the relay's `0.0.0.0:<port>` (#892 plan r8,
    /// r9), or `None` when the service manager passed none.
    ///
    /// The server never uses this socket. It keeps the returned descriptor
    /// (close-on-exec) and hands a duplicate to each embedded infraternal agent
    /// it starts, which runs the relay on it. A copy also stays here for the
    /// warm restart. `None` is never a reason to bind: the relay then stays off
    /// and says why, and the server still starts.
    ///
    /// # Errors
    /// A passed socket of the wrong type, family, address or port; the server
    /// then fails closed, because the socket unit is broken, not missing.
    #[cfg(all(feature = "remote", feature = "mesh", target_os = "linux"))]
    pub(crate) fn relay(&self, expected: SocketAddr) -> Result<Option<OwnedFd>, listen_fds::Error> {
        self.claim(Name::RelayUdp, expected, true)
    }

    /// The `remote-tcp` and `remote-udp` sockets for the `--remote-listen`
    /// address, or `None` to bind both. The two come as a pair: passing only
    /// one of them is refused, because the remote listener needs TCP and UDP
    /// on the same port and must not bind half of it itself.
    ///
    /// # Errors
    /// A refused socket, or a missing one while socket-activated or while its
    /// partner was passed.
    #[cfg(feature = "remote")]
    pub(crate) fn remote(
        &self,
        expected: SocketAddr,
    ) -> Result<Option<InheritedRemote>, listen_fds::Error> {
        let tcp = self.take(Name::RemoteTcp, expected)?;
        let udp = self.take(Name::RemoteUdp, expected)?;
        match (tcp, udp) {
            (Some(tcp), Some(udp)) => Ok(Some(InheritedRemote {
                tcp: tcp.into(),
                udp: udp.into(),
            })),
            (None, None) => Ok(None),
            (Some(_), None) => Err(listen_fds::Error::Missing(Name::RemoteUdp)),
            (None, Some(_)) => Err(listen_fds::Error::Missing(Name::RemoteTcp)),
        }
    }
}
