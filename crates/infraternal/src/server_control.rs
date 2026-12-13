//! Private server control socket shared by the restart and database checks.
//!
//! **Who may talk to whom (D436, #892).** The server admits requests from its own account
//! and from root ([`peer_uid_admitted`]). A client trusts the process on the other end only
//! when it runs as the client's own account, or, for a root client, as the account that owns
//! the data folder ([`peer_uid_is_server`]). The second rule is how `sudo infraternal
//! server …` reaches the unprivileged system server, which runs as `infraternal-server`.

use std::{
    io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::net::UnixListener;

/// The server's control listener and its owned filesystem entry. It admits the server's own
/// account and root ([`admitted`]).
pub(crate) struct Socket {
    /// Accepts local, credential-checked control requests.
    pub(crate) listener: UnixListener,
    /// Socket entry removed when its listener is dropped.
    path: PathBuf,
}

impl Socket {
    /// Bind the private endpoint without replacing a running server's listener.
    pub(crate) fn bind(data: &Path) -> io::Result<Self> {
        let directory = data.join("restart");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        let parent = std::fs::symlink_metadata(data)?;
        if !parent.is_dir()
            || parent.uid() != nix::unistd::Uid::effective().as_raw()
            || parent.mode() & 0o022 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let metadata = std::fs::symlink_metadata(&directory)?;
        if !metadata.is_dir()
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let path = directory.join("control.sock");
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket()
                    || metadata.uid() != nix::unistd::Uid::effective().as_raw()
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                // Never steal a live server's restart endpoint. A pathname left
                // by a completed exec or abrupt stop has no listener.
                if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
                std::fs::remove_file(&path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { listener, path })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether the server admits a control request from the socket peer `peer`: its own
/// account or root ([`peer_uid_admitted`] with this process's effective uid).
pub(crate) fn admitted(peer: &tokio::net::unix::UCred) -> bool {
    peer_uid_admitted(peer.uid(), nix::unistd::Uid::effective().as_raw())
}

/// Whether a server running as `server` admits a control request from kernel uid `peer`:
/// its own account, or root (plan r2 slice 2, D436, #892).
///
/// Root must be admitted because the unprivileged system server runs as
/// `infraternal-server` while its operator runs `sudo infraternal server …`. Root can already
/// replace the server's binary and data, so admitting it protects nothing less. Every other
/// account is refused, exactly as the release socket does (`release_control::call`).
#[must_use]
pub(crate) fn peer_uid_admitted(peer: u32, server: u32) -> bool {
    peer == server || peer == 0
}

/// Whether a client running as `me` may trust the process behind a data folder's control
/// socket, which runs as `peer`, when the data folder is owned by `owner`.
///
/// The process must run as the client's own account. Root may also talk to the account that
/// owns the data folder, which is how `sudo infraternal server …` reaches the unprivileged
/// system server (D436, #892). Anything else could be an impostor bound to the path.
#[must_use]
pub(crate) fn peer_uid_is_server(me: u32, peer: u32, owner: Option<u32>) -> bool {
    peer == me || (me == 0 && owner == Some(peer))
}

/// The account a client should expect the server of a data folder to run as: the client
/// itself, or, for root, the folder's owner (when it can be read). `server mesh status` uses
/// it, which builds only with the restart control.
#[cfg(any(feature = "remote", test))]
#[must_use]
pub(crate) fn server_account(me: u32, owner: Option<u32>) -> u32 {
    if me == 0 { owner.unwrap_or(0) } else { me }
}

/// The uid that owns the data folder `data`, without following a link; `None` when it
/// cannot be read.
pub(crate) fn data_owner(data: &Path) -> Option<u32> {
    std::fs::symlink_metadata(data)
        .ok()
        .map(|metadata| metadata.uid())
}

/// Add a Linux database request to the existing zero-length control framing.
#[cfg(target_os = "linux")]
pub(crate) const DATABASE_REQUEST: [u8; 3] = [0, 0, 2];

/// Number of ASCII bytes in the readiness challenge following the control opcode.
#[cfg(target_os = "linux")]
const CHALLENGE_LEN: usize = 32;

/// The name of the SQLite file whose identity the move needs to prove.
#[cfg(target_os = "linux")]
pub(crate) const DATABASE_NAME: &str = "infraternal.sqlite";

/// A bounded reply fits in the existing length-prefixed control frame.
#[cfg(target_os = "linux")]
const MAX_DATABASE_REPLY: usize = 16 * 1024;

/// One open main SQLite file as observed by the server process itself.
#[cfg(target_os = "linux")]
#[derive(Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub(crate) struct Database {
    /// Absolute filename of the open database.
    path: PathBuf,
    /// Device number of the open file.
    device: u64,
    /// Inode number of the open file.
    inode: u64,
}

#[cfg(target_os = "linux")]
impl Database {
    /// Build the identity for a pinned file, without consulting the pathname.
    pub(crate) fn new(path: PathBuf, metadata: &std::fs::Metadata) -> Self {
        Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

/// The live file and the answer to prove the HTTP peer is the same process.
#[cfg(target_os = "linux")]
#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct DatabaseProof {
    /// Identity of the file currently open in this process.
    pub(crate) database: Database,
    /// Expected HTTP answer to this query's one-use challenge.
    pub(crate) health: String,
}

/// Inspect only this process's handles, which are still visible with dump protection.
/// A pathname lookup alone would attest to a replacement SQLite never opened.
#[cfg(target_os = "linux")]
fn open_database(data: &Path) -> io::Result<Database> {
    let expected = std::path::absolute(data.join(DATABASE_NAME))?;
    let mut database = None;
    for fd in std::fs::read_dir("/proc/self/fd")? {
        let fd = fd?.path();
        if std::fs::read_link(&fd).is_ok_and(|path| path == expected)
            && let Ok(metadata) = fd.metadata()
            && metadata.is_file()
            && std::fs::read_link(&fd).is_ok_and(|path| path == expected)
        {
            let open = Database::new(expected.clone(), &metadata);
            if database.as_ref().is_some_and(|seen| *seen != open) {
                return Err(io::Error::other("server database handles disagree"));
            }
            database = Some(open);
        }
    }
    database.ok_or_else(|| io::Error::other("server has no open database at the configured path"))
}

/// Report the open file only after the caller has passed the owner check.
#[cfg(target_os = "linux")]
pub(crate) async fn send_database(
    socket: &mut tokio::net::UnixStream,
    data: &Path,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut challenge = [0; CHALLENGE_LEN];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.read_exact(&mut challenge),
    )
    .await??;
    let health = std::str::from_utf8(&challenge)
        .ok()
        .and_then(infraternal_server::move_health::proof)
        .ok_or(io::ErrorKind::InvalidData)?;
    // Walk the serving process's open descriptors off its async runtime.
    let data = data.to_owned();
    let database = tokio::task::spawn_blocking(move || open_database(&data)).await??;
    let payload = serde_json::to_vec(&DatabaseProof { database, health })?;
    if payload.len() > MAX_DATABASE_REPLY {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let length = u16::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        socket.write_u16(length).await?;
        socket.write_all(&payload).await
    })
    .await?
}

/// Query only the socket peer that runs as the server's account ([`peer_uid_is_server`]) and
/// owns its `MainPID`.
#[cfg(target_os = "linux")]
pub(crate) fn query_database(
    data: &Path,
    main_pid: u32,
    challenge: &str,
) -> io::Result<DatabaseProof> {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };

    let mut socket = UnixStream::connect(data.join("restart/control.sock"))?;
    let peer = nix::sys::socket::getsockopt(&socket, nix::sys::socket::sockopt::PeerCredentials)?;
    let me = nix::unistd::Uid::effective().as_raw();
    if !peer_uid_is_server(me, peer.uid(), data_owner(data))
        || u32::try_from(peer.pid()) != Ok(main_pid)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "database control peer does not match the service's main process",
        ));
    }
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.write_all(&DATABASE_REQUEST)?;
    socket.write_all(challenge.as_bytes())?;
    let mut length = [0; 2];
    socket.read_exact(&mut length)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 || length > MAX_DATABASE_REPLY {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut payload = vec![0; length];
    socket.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(io::Error::other)
}

/// Serve only the database operation on builds without restart support.
#[cfg(all(target_os = "linux", any(not(feature = "remote"), test)))]
pub(crate) async fn serve_database(socket: Socket, data: &Path) -> io::Result<()> {
    use tokio::io::AsyncReadExt;

    loop {
        let (mut stream, _) = socket.listener.accept().await?;
        if !stream.peer_cred().is_ok_and(|peer| admitted(&peer)) {
            continue;
        }
        let mut request = [0; DATABASE_REQUEST.len()];
        if tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut request),
        )
        .await
        .is_ok_and(|result| result.is_ok())
            && request == DATABASE_REQUEST
        {
            let _ = send_database(&mut stream, data).await;
        }
    }
}

#[cfg(test)]
mod tests {
    //! The peer-UID rules on their own, with every uid passed as a value, so they run as an
    //! ordinary account. The socket round trips are proved in the restart and move tests.
    use super::{peer_uid_admitted, peer_uid_is_server, server_account};

    /// Unprivileged system server account in these tests.
    const SERVER: u32 = 60_600;

    /// The server admits its own account and root, and nobody else.
    #[test]
    fn peer_uid_server_admits_itself_and_root_only() {
        assert!(peer_uid_admitted(SERVER, SERVER));
        assert!(peer_uid_admitted(0, SERVER));
        assert!(peer_uid_admitted(0, 0));
        assert!(!peer_uid_admitted(1000, SERVER));
        assert!(!peer_uid_admitted(65_534, SERVER));
        assert!(!peer_uid_admitted(SERVER, 0));
    }

    /// A client trusts its own account, and root also trusts the data folder's owner.
    #[test]
    fn peer_uid_client_trusts_own_account_or_owner_for_root() {
        assert!(peer_uid_is_server(1000, 1000, Some(1000)));
        assert!(peer_uid_is_server(0, 0, Some(0)));
        assert!(peer_uid_is_server(0, SERVER, Some(SERVER)));
        // Root never trusts another account than the folder's owner.
        assert!(!peer_uid_is_server(0, 1000, Some(SERVER)));
        assert!(!peer_uid_is_server(0, SERVER, None));
        // An ordinary account never trusts a process of another account, even the owner.
        assert!(!peer_uid_is_server(1000, SERVER, Some(SERVER)));
        assert!(!peer_uid_is_server(SERVER, 0, Some(0)));
    }

    /// Root expects the folder's owner; everyone else expects themselves.
    #[test]
    fn peer_uid_expected_server_account() {
        assert_eq!(server_account(0, Some(SERVER)), SERVER);
        assert_eq!(server_account(0, None), 0);
        assert_eq!(server_account(1000, Some(SERVER)), 1000);
    }
}
