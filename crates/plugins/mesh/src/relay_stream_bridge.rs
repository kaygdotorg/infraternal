//! Local entrance for WebSocket traffic from the app server to its embedded relay role.
//!
//! The app process passes only opaque inner TLS bytes. The deployment CA authentication
//! and relay table stay in the role alongside the QUIC listener.

use infraternal_plugin_relay::relay::{Limits, StreamAcceptor};
use std::{
    fs::{self, File, OpenOptions},
    io,
    net::Ipv6Addr,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::AsyncReadExt,
    net::UnixListener,
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
};

/// Own the local socket name, retiring it on role changes or a clean shutdown.
pub(super) struct Listener {
    path: PathBuf,
    accept: JoinHandle<()>,
    _lock: nix::fcntl::Flock<File>,
}

impl Listener {
    /// Bind inside the role's private state directory, where the server can reach it.
    pub(super) fn bind(directory: &Path, relay: StreamAcceptor) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != nix::unistd::geteuid().as_raw()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(directory.join("relay-stream.lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let lock = nix::fcntl::Flock::lock(lock, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| io::Error::from(error))?;
        let path = directory.join(crate::relay_list::STREAM_SOCKET);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        let accept = tokio::spawn(accept(listener, relay));
        Ok(Self {
            path,
            accept,
            _lock: lock,
        })
    }
}

impl Drop for Listener {
    /// Retire the name while still holding the lock, before any successor can bind it.
    fn drop(&mut self) {
        self.accept.abort();
        let _ = fs::remove_file(&self.path);
    }
}

/// Bound local tasks before spawning them. The relay applies its own pre-auth and host bounds.
async fn accept(listener: UnixListener, relay: StreamAcceptor) {
    let limits = Limits::default();
    let slots = Arc::new(Semaphore::new(limits.hosts + limits.handshakes));
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            next = listener.accept() => {
                let Ok((mut stream, _)) = next else { return };
                if let Ok(slot) = slots.clone().try_acquire_owned() {
                    let relay = relay.clone();
                    sessions.spawn(async move {
                        let _slot = slot;
                        // The same-UID HTTP process supplies the trusted source before sending
                        // ciphertext, so unrelated clients do not share the relay's IP quota.
                        let mut source = [0; 16];
                        if tokio::time::timeout(limits.handshake, stream.read_exact(&mut source))
                            .await.is_ok_and(|read| read.is_ok())
                        {
                            relay.serve_bridged(stream, Ipv6Addr::from(source).into()).await;
                        }
                    });
                }
            }
            _ = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }
}
