//! Tests of this host's node identity: the key file, its installation binding, and the
//! mesh folder beside it (#801 U5). They moved here with the code (#876) and run on Linux and
//! macOS alike.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::os::unix::fs::PermissionsExt as _;

/// A private scratch folder removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    /// A fresh 0700 folder under the temporary directory.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("ni-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    /// Remove the scratch folder even when an assertion failed.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The identity key is created once, 0600, and read back as the same key; a file another
/// account could read is refused instead of trusted.
#[test]
fn identity_key_is_private_stable_and_refused_when_readable() {
    let scratch = Scratch::new();
    let directory = scratch.0.join(IDENTITY_DIRECTORY);
    let installation = Uuid::new_v4();
    let first = load_or_create_identity(&directory, installation).unwrap();
    let file = directory.join(IDENTITY_FILE);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let again = load_or_create_identity(&directory, installation).unwrap();
    assert_eq!(first.public_key().to_bytes(), again.public_key().to_bytes());

    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(load_or_create_identity(&directory, installation).is_err());
}

/// A FIFO at the key's name is refused at once by both readers, the agent's load and `up`'s
/// installation read, instead of blocking until something writes to it (Astra #901 r13).
#[test]
fn a_fifo_at_the_identity_key_is_refused_without_blocking() {
    let scratch = Scratch::new();
    let directory = scratch.0.join(IDENTITY_DIRECTORY);
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    nix::unistd::mkfifo(
        &directory.join(IDENTITY_FILE),
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    )
    .unwrap();
    assert!(load_or_create_identity(&directory, Uuid::new_v4()).is_err());
    let error = stored_installation(&scratch.0).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

/// The mesh `WireGuard` key survives what a reboot does to a host joined with `infraternal up`:
/// its runtime folder (`/run/infraternal`) is emptied and the agent starts again. The mesh files
/// live beside the node identity key in the data folder, so the mesh store opened after the
/// reboot reads back the same key (#801 U5 S3). Before, they lived in the runtime folder and a
/// fresh key was made after every boot.
#[cfg(all(feature = "mesh", target_os = "linux"))]
#[test]
fn the_mesh_key_survives_a_cleared_runtime_folder() {
    use infraternal_plugin_mesh::node_state::Store;
    let data = Scratch::new();
    let runtime = Scratch::new();
    let home = IdentityHome {
        data: data.0.clone(),
        installation: Uuid::new_v4(),
    };
    let folder = mesh_home_in(&runtime.0, Some(&home)).unwrap();
    let (store, _) = Store::open(&folder).unwrap();
    store.write_private_key(&[0x5a; 32]).unwrap();
    drop(store);
    // A reboot: the runtime folder is emptied, and the new process opens the mesh store again.
    std::fs::remove_dir_all(&runtime.0).unwrap();
    std::fs::create_dir(&runtime.0).unwrap();
    std::fs::set_permissions(&runtime.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let folder = mesh_home_in(&runtime.0, Some(&home)).unwrap();
    let (store, _) = Store::open(&folder).unwrap();
    let key = store
        .read_private_key()
        .unwrap()
        .expect("the mesh key is still there");
    assert_eq!(key.as_slice(), &[0x5a; 32]);
    // It sits beside the identity key, and the folder is private.
    assert_eq!(folder, data.0.join(IDENTITY_DIRECTORY).join(MESH_DIRECTORY));
    let mode = std::fs::metadata(&folder).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

/// A process without an identity home (the server's embedded agent) keeps its mesh files in the
/// runtime folder it was given, as before; a mesh folder that others can read is refused.
#[cfg(all(feature = "mesh", target_os = "linux"))]
#[test]
fn the_mesh_folder_needs_a_home_and_must_be_private() {
    let data = Scratch::new();
    let runtime = Scratch::new();
    assert_eq!(mesh_home_in(&runtime.0, None).unwrap(), runtime.0);
    let home = IdentityHome {
        data: data.0.clone(),
        installation: Uuid::new_v4(),
    };
    let folder = mesh_home_in(&runtime.0, Some(&home)).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(mesh_home_in(&runtime.0, Some(&home)).is_err());
}

/// A key file left by an earlier installation in the same data folder is replaced with a fresh
/// key, because a reinstall is a new host; going back to the earlier ID does not revive it.
#[test]
fn a_key_from_another_installation_is_replaced_not_reused() {
    let scratch = Scratch::new();
    let directory = scratch.0.join(IDENTITY_DIRECTORY);
    let earlier = Uuid::new_v4();
    let current = Uuid::new_v4();
    let old = load_or_create_identity(&directory, earlier).unwrap();
    let new = load_or_create_identity(&directory, current).unwrap();
    assert_ne!(old.public_key().to_bytes(), new.public_key().to_bytes());
    let bytes = std::fs::read(directory.join(IDENTITY_FILE)).unwrap();
    assert_eq!(bytes.len(), IDENTITY_FILE_BYTES);
    assert_eq!(&bytes[..4], &IDENTITY_MARKER);
    assert_eq!(&bytes[4..20], current.as_bytes());
    let mode = std::fs::metadata(directory.join(IDENTITY_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let back = load_or_create_identity(&directory, earlier).unwrap();
    assert_ne!(old.public_key().to_bytes(), back.public_key().to_bytes());
    // No temporary file is left behind.
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
}

/// A damaged key file (wrong size or unknown marker) is refused and left in place for a person
/// to look at; it is never silently replaced by a new key.
#[test]
fn a_damaged_key_file_is_refused_and_kept() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let scratch = Scratch::new();
    let directory = scratch.0.join(IDENTITY_DIRECTORY);
    let installation = Uuid::new_v4();
    load_or_create_identity(&directory, installation).unwrap();
    let file = directory.join(IDENTITY_FILE);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[0] ^= 0xff;
    std::fs::write(&file, &bytes).unwrap();
    // The secret key has no `Debug` (it must never print), so match the error out instead of `unwrap_err`.
    let Err(error) = load_or_create_identity(&directory, installation) else {
        panic!("a damaged key file must be refused");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(std::fs::read(&file).unwrap(), bytes);

    std::fs::remove_file(&file).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)
        .unwrap();
    assert!(load_or_create_identity(&directory, installation).is_err());
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 0);
}

/// The names the agent's writers give their half-written copies are the ones
/// [`IDENTITY_ENTRIES`] says, so `up --start-over` removes a copy the agent left and nothing
/// that only looks like one (#801 L1).
#[test]
fn identity_entries_name_the_copies_the_writers_make() {
    let entry = |name: &str| *IDENTITY_ENTRIES.iter().find(|e| e.name == name).unwrap();
    let base = Path::new("/state/node-identity");
    let copy = |path: PathBuf| path.file_name().unwrap().as_encoded_bytes().to_vec();
    for name in [
        IDENTITY_FILE,
        ROTATION_PENDING_FILE,
        crate::host_roster::ANCHOR_FILE,
        crate::host_roster::GENESIS_DEPLOYMENT_FILE,
    ] {
        let made = copy(uuid_temporary(&base.join(name)));
        assert_eq!(entry(name).kind_of(&made), Some(EntryKind::File), "{name}");
    }
    let pointer = entry(crate::host_roster::CURRENT_LINK);
    let made = copy(pid_temporary(&base.join(pointer.name)));
    assert_eq!(pointer.kind_of(&made), Some(EntryKind::Link));
    assert_eq!(pointer.kind_of(b"roster-current"), Some(EntryKind::Link));
    // The edges the writers can reach: the largest process ID, and every variant nibble.
    assert_eq!(
        pointer.kind_of(b"roster-current.4294967295.new"),
        Some(EntryKind::Link)
    );
    for variant in ['8', '9', 'a', 'b'] {
        let name = format!("key.0123456789ab4def{variant}123456789abcdef.new");
        assert_eq!(
            entry(IDENTITY_FILE).kind_of(name.as_bytes()),
            Some(EntryKind::File),
            "{name}"
        );
    }
    assert_eq!(
        entry(MESH_DIRECTORY).kind_of(b"mesh"),
        Some(EntryKind::Folder)
    );
    // Names that only look like a copy are a person's, never the agent's.
    for (name, other) in [
        (IDENTITY_FILE, &b"key.personal.new"[..]),
        (crate::host_roster::ANCHOR_FILE, b"roster-anchor.backup.new"),
        (crate::host_roster::ANCHOR_FILE, b"roster-anchor.1234.new"),
        (IDENTITY_FILE, b"key.0123456789ABCDEF0123456789abcdef.new"),
        // 32 hex digits that are not a version 4 UUID: all zeros, version 1, variant c.
        (IDENTITY_FILE, b"key.00000000000000000000000000000000.new"),
        (IDENTITY_FILE, b"key.0123456789ab1def8123456789abcdef.new"),
        (IDENTITY_FILE, b"key.0123456789ab4defc123456789abcdef.new"),
        // Process IDs past u32::MAX, zero, or signed.
        (
            crate::host_roster::CURRENT_LINK,
            b"roster-current.4294967296.new",
        ),
        (
            crate::host_roster::CURRENT_LINK,
            b"roster-current.9999999999.new",
        ),
        (crate::host_roster::CURRENT_LINK, b"roster-current.0.new"),
        (
            crate::host_roster::CURRENT_LINK,
            b"roster-current.+1234.new",
        ),
        (IDENTITY_FILE, b"key.0123456789abcdef0123456789abcde.new"),
        (IDENTITY_FILE, b"key..new"),
        (crate::host_roster::CURRENT_LINK, b"roster-current.abc.new"),
        (crate::host_roster::CURRENT_LINK, b"roster-current.0123.new"),
        (crate::host_roster::CURRENT_LINK, b"roster-current..new"),
        (
            crate::host_roster::REJOINING_FILE,
            b"roster-rejoining.1234.new",
        ),
        (MESH_DIRECTORY, b"mesh.0123456789abcdef0123456789abcdef.new"),
        (
            IDENTITY_FILE,
            b"key.0123456789abcdef0123456789abcdef.new.old",
        ),
    ] {
        assert_eq!(entry(name).kind_of(other), None, "{}", other.escape_ascii());
    }
}
