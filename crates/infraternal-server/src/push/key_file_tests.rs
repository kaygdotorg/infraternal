//! Checks that the VAPID key lives only in a private 0600 file, made on first
//! start, survives a restart, and that unsafe files are refused (#770, J1926).

use super::*;
use crate::push::Push;
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};

/// A private scratch directory under the test state root, removed on drop.
struct Directory(PathBuf);

impl Directory {
    /// Create a fresh 0700 directory with a unique name.
    fn new() -> Self {
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT")
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let path = root.join(format!("vapid-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A migrated in-memory database, as the server opens it (for [`Push::new`]).
async fn database() -> sqlx::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    crate::auth::Auth::new(
        pool.clone(),
        "push.example.test",
        "https://push.example.test",
    )
    .await
    .unwrap();
    pool
}

/// The admin-facing text of a refusal; panics on success.
fn problem<T>(result: Result<T, String>) -> String {
    match result {
        Err(problem) => problem,
        Ok(_) => panic!("expected a refusal"),
    }
}

/// A first start writes a private key file and leaves no temporary, and a
/// restart reads the same key.
#[test]
fn a_fresh_server_writes_a_0600_key_file() {
    let directory = Directory::new();
    let key = load_or_create(&directory.0).unwrap();
    let metadata = std::fs::symlink_metadata(directory.0.join(FILE)).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    // No temporary is left beside the key.
    let names: Vec<_> = std::fs::read_dir(&directory.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from(FILE)]);
    let der = read_private(&directory.0.join(FILE)).unwrap();
    assert_eq!(VapidKey::from_der(&der).unwrap().public(), key.public());

    // A restart (same directory) reads the same key.
    let again = load_or_create(&directory.0).unwrap();
    assert_eq!(again.public(), key.public());
}

/// A key file others can read, a symbolic link, a truncated key, or one that holds no key
/// stops startup with a message that names the file and the fix.
#[test]
fn a_file_that_others_can_read_or_garbage_is_refused() {
    let directory = Directory::new();
    load_or_create(&directory.0).unwrap();
    let path = directory.0.join(FILE);
    let shown = path.display().to_string();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let text = problem(load_or_create(&directory.0));
    assert!(text.contains(&shown), "{text}");
    assert!(text.contains("mode 644"), "{text}");
    assert!(text.contains(&format!("chmod 600 {shown}")), "{text}");

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let real = directory.0.join("real.key");
    std::fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    let text = problem(load_or_create(&directory.0));
    assert!(
        text.contains("symbolic link") && text.contains(&shown),
        "{text}"
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(&real, &path).unwrap();

    // A truncated key (a crash or a bad copy cut it short) is not a key.
    let whole = std::fs::read(&path).unwrap();
    std::fs::write(&path, &whole[..whole.len() / 2]).unwrap();
    let text = problem(load_or_create(&directory.0));
    assert!(
        text.contains(&shown) && text.contains("does not hold a push key"),
        "{text}"
    );

    std::fs::write(&path, b"not a key").unwrap();
    let text = problem(load_or_create(&directory.0));
    assert!(
        text.contains(&shown) && text.contains("does not hold a push key"),
        "{text}"
    );
}

/// A directory others can write is refused before any file is written.
#[test]
fn a_directory_others_can_write_is_refused() {
    let directory = Directory::new();
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    let text = problem(load_or_create(&directory.0));
    let shown = directory.0.display();
    assert!(text.contains(&format!("chmod go-w {shown}")), "{text}");
    assert!(text.contains("mode 777"), "{text}");
    assert!(directory.0.join(FILE).symlink_metadata().is_err());
}

/// Two push services on the same directory (a restart) advertise the same
/// public key, and a loaded key is never replaced.
#[tokio::test]
async fn the_push_service_advertises_the_file_key_across_restarts() {
    let directory = Directory::new();
    let first = Push::new(database().await, "https://push.example.test");
    first.use_key_file(&directory.0).unwrap();
    let second = Push::new(database().await, "https://push.example.test");
    second.use_key_file(&directory.0).unwrap();
    assert_eq!(
        first.public_key().await.unwrap(),
        second.public_key().await.unwrap()
    );
    assert!(
        first.use_key_file(&directory.0).is_err(),
        "a key in use is never swapped"
    );
}
