//! The server's own host as a roster host (U5, #801, D436, owner K1).
//!
//! The server's host runs its own infraternal agent: the socketpair child the server starts
//! (`agent --fd`). Every other host has an installation ID and a node identity key that the
//! roster names; this module gives the server's host the same, so the genesis can list it (with
//! the relay role, never `secrets`: D537 Q3, #1134), it can verify the roster at link time, and
//! other hosts' peer gates keep its mesh node.
//!
//! The folder is `<server data>/host`, mode 0700, owned by the server's user:
//! - `installation-id`: this host's installation ID as hyphenated UUID text, mode 0600, written
//!   once and never replaced;
//! - `node-identity/`: created by the child itself when it first needs its key, exactly as on
//!   every other host.
//!
//! Only the folder path and the ID cross to the child, as arguments; no key material ever does.

use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::{io, path::Path};

use uuid::Uuid;

/// Folder inside the server's data folder that holds its own host's identity.
#[cfg(target_os = "linux")]
pub(crate) const HOST_DIRECTORY: &str = "host";
/// File inside [`HOST_DIRECTORY`] holding the installation ID.
#[cfg(target_os = "linux")]
const INSTALLATION_FILE: &str = "installation-id";

/// The server host's identity home, as handed to its infraternal agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerHost {
    /// The data folder the child keeps `node-identity/` in.
    pub(crate) data: PathBuf,
    /// The server host's installation ID, the same across restarts.
    pub(crate) installation: Uuid,
}

/// Open (or create once) the server host's identity folder inside `server_data`.
///
/// # Errors
/// A folder or ID file that is not private to this user, a damaged ID file, or a filesystem
/// error. Nothing is replaced then: a new ID would make the server's host a stranger to its
/// own roster.
#[cfg(target_os = "linux")]
pub(crate) fn open(server_data: &Path) -> io::Result<ServerHost> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
    let data = server_data.join(HOST_DIRECTORY);
    match std::fs::DirBuilder::new().mode(0o700).create(&data) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let folder = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(&data)?;
    let metadata = folder.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(not_private());
    }
    let installation = match read_installation(&folder)? {
        Some(installation) => installation,
        None => write_installation_once(&folder)?,
    };
    Ok(ServerHost { data, installation })
}

/// The refusal for a folder or file others could change.
#[cfg(target_os = "linux")]
fn not_private() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the server host's identity folder is not private",
    )
}

/// Read the ID file: `None` when absent; refused when not a private regular file of this user
/// or not one hyphenated UUID.
#[cfg(target_os = "linux")]
fn read_installation(folder: &std::fs::File) -> io::Result<Option<Uuid>> {
    use nix::{errno::Errno, fcntl::OFlag, sys::stat::Mode};
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let opened = match nix::fcntl::openat(
        folder,
        INSTALLATION_FILE,
        OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => std::fs::File::from(fd),
        Err(Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = opened.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.len() != 36
    {
        return Err(not_private());
    }
    let mut text = String::with_capacity(37);
    opened.take(37).read_to_string(&mut text)?;
    Uuid::try_parse(&text)
        .ok()
        .filter(|id| id.hyphenated().to_string() == text)
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "damaged installation ID"))
}

/// Write a fresh ID exactly once. A private temporary file is linked into place, which fails
/// if another start won the race; then the winner's ID is read back.
#[cfg(target_os = "linux")]
fn write_installation_once(folder: &std::fs::File) -> io::Result<Uuid> {
    use nix::{
        fcntl::{AtFlags, OFlag, openat},
        sys::stat::Mode,
        unistd::{UnlinkatFlags, linkat, unlinkat},
    };
    use std::io::Write as _;
    let installation = Uuid::new_v4();
    let temporary = format!("{INSTALLATION_FILE}.{}.new", Uuid::new_v4().simple());
    let mut created = std::fs::File::from(openat(
        folder,
        temporary.as_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )?);
    let linked = created
        .write_all(installation.hyphenated().to_string().as_bytes())
        .and_then(|()| created.sync_all())
        .and_then(|()| {
            linkat(
                folder,
                temporary.as_str(),
                folder,
                INSTALLATION_FILE,
                AtFlags::empty(),
            )
            .map_err(io::Error::from)
        });
    let _ = unlinkat(folder, temporary.as_str(), UnlinkatFlags::NoRemoveDir);
    match linked {
        Ok(()) => {
            folder.sync_all()?;
            Ok(installation)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // The winning starter could still be on its way to syncing the link.
            let installed = read_installation(folder)?.ok_or(io::ErrorKind::NotFound)?;
            folder.sync_all()?;
            Ok(installed)
        }
        Err(error) => Err(error),
    }
}

/// The server host's installation ID across restarts, and refusal of shared or damaged files.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// A private scratch folder, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        /// Make a new private (0700) scratch folder under the system temp folder.
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("server-host-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The permission bits of `path`.
    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A server restart opens the same host: same folder, same installation ID, private modes.
    #[test]
    fn the_server_host_keeps_one_installation_id_across_restarts() {
        let data = Scratch::new();
        let first = open(&data.0).unwrap();
        assert_eq!(first.data, data.0.join(HOST_DIRECTORY));
        assert_eq!(mode(&first.data), 0o700);
        assert_eq!(mode(&first.data.join(INSTALLATION_FILE)), 0o600);
        let again = open(&data.0).unwrap();
        assert_eq!(again, first);
        assert_ne!(first.installation, Uuid::nil());
    }

    /// A readable folder or ID file, or a damaged ID, is refused and left alone.
    #[test]
    fn a_shared_or_damaged_host_folder_is_refused_and_kept() {
        let data = Scratch::new();
        let host = open(&data.0).unwrap();
        let file = host.data.join(INSTALLATION_FILE);

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open(&data.0).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        std::fs::set_permissions(&host.data, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open(&data.0).is_err());
        std::fs::set_permissions(&host.data, std::fs::Permissions::from_mode(0o700)).unwrap();

        std::fs::write(&file, b"not a uuid").unwrap();
        assert!(open(&data.0).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"not a uuid");
    }

    /// A FIFO at the installation ID is refused without waiting for a writer.
    #[test]
    fn a_fifo_installation_id_is_refused_without_blocking() {
        let data = Scratch::new();
        let host = open(&data.0).unwrap();
        let file = host.data.join(INSTALLATION_FILE);
        std::fs::remove_file(&file).unwrap();
        nix::unistd::mkfifo(&file, nix::sys::stat::Mode::S_IRUSR).unwrap();
        assert_eq!(
            open(&data.0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
