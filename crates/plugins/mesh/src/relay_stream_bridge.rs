//! Local entrance for WebSocket traffic from the app server to its embedded relay role.
//!
//! The app process passes only opaque inner TLS bytes. The deployment CA authentication
//! and relay table stay in the role alongside the QUIC listener.

use infraternal_plugin_relay::relay::{Limits, StreamAcceptor};
use std::{
    fs::{self, File, OpenOptions},
    io,
    net::Ipv6Addr,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::AsyncReadExt,
    net::{UnixListener, UnixStream},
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
        // Only the role's own account (the same UID as the HTTPS process) may connect. The
        // directory is already 0700; this keeps the socket closed if it is ever moved.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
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

/// After an `accept(2)` error, how long the loop waits before it tries again. Short enough
/// that a brief file-descriptor shortage costs relay clients one retry, long enough that a
/// persistent error does not spin a core.
const ACCEPT_RETRY: std::time::Duration = std::time::Duration::from_millis(100);

/// Bound local tasks before spawning them. The relay applies its own pre-auth and host bounds.
///
/// The loop never ends on an `accept(2)` error. Errors such as `ECONNABORTED`, `EMFILE`
/// and `ENFILE` are transient, and ending here would leave the socket on disk while
/// `RelaysReply.websocket` still promises an HTTPS entrance (J1399 P1-2). The loop logs the
/// error kind, waits [`ACCEPT_RETRY`] and accepts again. Only dropping the [`Listener`]
/// (role change or shutdown) stops it.
async fn accept(listener: UnixListener, relay: StreamAcceptor) {
    let listener = Arc::new(listener);
    serve_connections(
        move || {
            let listener = listener.clone();
            async move { listener.accept().await.map(|(stream, _)| stream) }
        },
        relay,
    )
    .await;
}

/// The accept loop itself, over any source of connections (`accept(2)` in production).
async fn serve_connections<Next, Accepted>(mut next: Next, relay: StreamAcceptor)
where
    Next: FnMut() -> Accepted,
    Accepted: std::future::Future<Output = io::Result<UnixStream>>,
{
    let limits = Limits::default();
    let slots = Arc::new(Semaphore::new(limits.hosts + limits.handshakes));
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            next = next() => {
                let mut stream = match next {
                    Ok(stream) => stream,
                    Err(error) => {
                        tracing::warn!(kind = ?error.kind(), "relay: the HTTPS entrance could not accept; retrying");
                        // sleep: back off after a failed accept(2) instead of spinning (see above).
                        tokio::time::sleep(ACCEPT_RETRY).await;
                        continue;
                    }
                };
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

#[cfg(all(test, feature = "test-support"))]
/// The HTTPS entrance keeps accepting after a transient `accept(2)` error (J1399 P1-2).
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use infraternal_plugin_relay::{
        relay::Relay,
        testing::{Authority, Purpose},
    };
    use std::{collections::VecDeque, sync::Mutex, time::Duration};
    use tokio::io::AsyncWriteExt;

    /// One aborted accept must not end the loop: the next connection is still served.
    ///
    /// The fake source yields `ECONNABORTED` once, then the role end of a socket pair. The
    /// test keeps every role end it has not handed out, so a loop that gave up would leave
    /// the client end open forever. A served connection instead ends promptly, because the
    /// relay refuses the junk that is not a TLS `ClientHello`.
    #[tokio::test]
    async fn a_transient_accept_error_does_not_end_the_entrance() {
        let mut ca = Authority::new();
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            ca.issue(Purpose::Relay("relay.example.org")),
            Limits::default(),
            Arc::new(|_| true),
        )
        .unwrap();
        let (mut client, role) = UnixStream::pair().unwrap();
        let queue: Arc<Mutex<VecDeque<io::Result<UnixStream>>>> =
            Arc::new(Mutex::new(VecDeque::from([
                Err(io::ErrorKind::ConnectionAborted.into()),
                Ok(role),
            ])));
        let source = queue.clone();
        let entrance = tokio::spawn(serve_connections(
            move || {
                let next = source.lock().unwrap().pop_front();
                async move {
                    match next {
                        Some(next) => next,
                        None => std::future::pending().await,
                    }
                }
            },
            relay.stream_acceptor(),
        ));
        client.write_all(&[0; 16]).await.unwrap();
        client.write_all(b"not a TLS ClientHello").await.unwrap();
        let mut rest = Vec::new();
        let ended =
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest)).await;
        assert!(
            ended.is_ok(),
            "the connection after the aborted accept was never served"
        );
        assert!(queue.lock().unwrap().is_empty());
        entrance.abort();
        relay.close().await;
    }
}
