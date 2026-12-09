//! Where the server's VAPID signing key lives: a 0600 file in the server's data
//! directory, never in the database (owner decision 2026-12-06, #770, J1926).
//!
//! The key must be readable with no administrator present, like the TLS leaf
//! keys (D168) and the mesh private key, and the server has no at-rest key to
//! wrap it with. So it follows the same rule as those keys: a private file the
//! server account owns, mode 0600, in a directory nobody else can write,
//! written through a synced temporary and an atomic rename, read through a
//! no-follow descriptor. A database copy or backup therefore never carries it.
//!
//! The file holds the PKCS#8 DER form of the P-256 key ([`FILE`]). Its bytes
//! and its contents are never logged; errors name only the step that failed.
//!
//! # Moving an old key out of the database
//!
//! Servers that ran the first push build keep the key in the `push_vapid`
//! table. [`load_or_create`] moves it in one step at startup: it writes the
//! row's key to the file durably first, then drops the table. A crash between
//! the two leaves the file in place, and the next start only drops the table,
//! so the key is never lost and never generated twice. Browsers stay
//! subscribed because the public key does not change.
use super::crypto::VapidKey;
use sqlx::SqlitePool;
use std::{
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// The key file's name inside the server's data directory.
pub(crate) const FILE: &str = "push-vapid.key";

/// Why the server cannot use its key file, in words an admin can act on.
///
/// Each problem names the path, says what is wrong, and gives the command
/// that fixes it. Its text never holds key bytes.
#[derive(Debug)]
pub(crate) enum KeyFileError {
    /// The database step (reading an old row or dropping the table) failed.
    Database(sqlx::Error),
    /// The file or its directory is unsafe, unreadable or holds no key.
    Unusable(String),
}

impl From<sqlx::Error> for KeyFileError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// Load the VAPID key from `directory/`[`FILE`], creating it when missing.
///
/// When the file is missing and the database still holds a key from an older
/// build, that key is written to the file instead of a new one. In every case
/// the old `push_vapid` table is dropped once the file is durable.
/// # Errors
/// [`KeyFileError::Unusable`] for a directory or file that is not private to
/// this account, a file that does not hold a P-256 PKCS#8 key, or a failed
/// write; [`KeyFileError::Database`] for a failed database step.
pub(crate) async fn load_or_create(
    pool: &SqlitePool,
    directory: &Path,
) -> Result<VapidKey, KeyFileError> {
    safe_directory(directory).map_err(KeyFileError::Unusable)?;
    let path = directory.join(FILE);
    let key = if path.symlink_metadata().is_ok() {
        let der = read_private(&path).map_err(KeyFileError::Unusable)?;
        VapidKey::from_der(&der).map_err(|_| KeyFileError::Unusable(no_key(&path)))?
    } else {
        let key = match old_row(pool).await? {
            Some(der) => VapidKey::from_der(&der).map_err(|_| {
                KeyFileError::Unusable(
                    "the push key saved in the server database is not a valid key".into(),
                )
            })?,
            None => VapidKey::generate()
                .map_err(|_| KeyFileError::Unusable("could not make a new push key".into()))?,
        };
        let der = key
            .to_der()
            .map_err(|_| KeyFileError::Unusable("could not encode the push key".into()))?;
        write(directory, &der).map_err(|error| {
            KeyFileError::Unusable(format!(
                "could not write the push key file {}: {}. Check that the disk has room and \
                 that the server account can write {}",
                path.display(),
                error.kind(),
                directory.display()
            ))
        })?;
        key
    };
    // Only after the file is durable: the database must not keep a copy.
    sqlx::query("DROP TABLE IF EXISTS push_vapid")
        .execute(pool)
        .await?;
    Ok(key)
}

/// The key an older build kept in the `push_vapid` row, if the table and row
/// still exist.
async fn old_row(pool: &SqlitePool) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, sqlx::Error> {
    let table: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='push_vapid'",
    )
    .fetch_optional(pool)
    .await?;
    if table.is_none() {
        return Ok(None);
    }
    let der: Option<Vec<u8>> = sqlx::query_scalar("SELECT private_key FROM push_vapid WHERE id=1")
        .fetch_optional(pool)
        .await?;
    Ok(der.map(zeroize::Zeroizing::new))
}

/// Write `der` as `directory/`[`FILE`] through a synced 0600 temporary and an
/// atomic rename, then sync the directory, the same steps the TLS leaf uses.
fn write(directory: &Path, der: &[u8]) -> io::Result<()> {
    let pending = directory.join(format!(".{FILE}-{}.pending", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&pending)?;
        // The umask can only remove bits, but say the mode outright anyway.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(der)?;
        file.sync_all()?;
        std::fs::rename(&pending, directory.join(FILE))?;
        std::fs::File::open(directory)?.sync_all()
    })();
    let _ = std::fs::remove_file(&pending);
    result
}

/// The largest key file the server reads; a P-256 PKCS#8 key is ~140 bytes.
const FILE_LIMIT_BYTES: usize = 4096;
/// [`FILE_LIMIT_BYTES`] in the type file sizes and `take` use.
const FILE_LIMIT: u64 = FILE_LIMIT_BYTES as u64;

/// The message for a file that exists but holds no usable key.
fn no_key(path: &Path) -> String {
    format!(
        "the push key file {} does not hold a push key. Restore it from a backup, or delete \
         it so the server makes a new one (each browser must then turn notifications on again)",
        path.display()
    )
}

/// The effective user id the server runs as, for ownership checks and fixes.
fn server_uid() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

/// Read a key file through a no-follow descriptor and check the opened inode,
/// not an earlier path lookup: a regular file this account owns, that no other
/// account can read or write, at most [`FILE_LIMIT`] bytes. The TLS leaf
/// reader applies the same rule; this one also builds without the `remote`
/// feature.
/// # Errors
/// A message that names `path`, the broken rule and the command that fixes it.
pub(crate) fn read_private(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let shown = path.display();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            if error.raw_os_error() == Some(nix::libc::ELOOP) {
                format!(
                    "the push key file {shown} is a symbolic link. Replace it with the real \
                     file: mv \"$(readlink -f {shown})\" {shown}"
                )
            } else {
                format!(
                    "could not open the push key file {shown}: {}. Check that the server \
                     account (uid {}) can read it",
                    error.kind(),
                    server_uid()
                )
            }
        })?;
    let metadata = file.metadata().map_err(|error| {
        format!(
            "could not inspect the push key file {shown}: {}",
            error.kind()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "the push key file {shown} is not a regular file. Move it away so the server can \
             make a new key"
        ));
    }
    if metadata.uid() != server_uid() {
        return Err(format!(
            "the push key file {shown} belongs to uid {}, but the server runs as uid {}. Fix: \
             chown {} {shown}",
            metadata.uid(),
            server_uid(),
            server_uid()
        ));
    }
    let mode = metadata.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "the push key file {shown} can be used by other accounts (mode {mode:03o}). Fix: \
             chmod 600 {shown}"
        ));
    }
    if metadata.len() > FILE_LIMIT {
        return Err(no_key(path));
    }
    // Sized above the limit so the read never reallocates and leaves a stray
    // copy of key bytes behind; the buffer is wiped when dropped.
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(FILE_LIMIT_BYTES + 1));
    file.take(FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read the push key file {shown}: {}", error.kind()))?;
    if bytes.len() > FILE_LIMIT_BYTES {
        return Err(no_key(path));
    }
    Ok(bytes)
}

/// Require a real directory owned by this account that no other account can
/// write, the rule the server already applies to its data directory. Others
/// may be allowed to enter it (a service manager may create it 0755): the
/// key file's own 0600 mode keeps them from reading the key, and they cannot
/// swap the file because they cannot write the directory.
/// # Errors
/// A message that names `directory`, the broken rule and the fix.
fn safe_directory(directory: &Path) -> Result<(), String> {
    let shown = directory.display();
    let metadata = std::fs::symlink_metadata(directory).map_err(|error| {
        format!(
            "could not inspect the server data directory {shown}: {}",
            error.kind()
        )
    })?;
    if !metadata.is_dir() {
        return Err(format!(
            "the server data directory {shown} is not a directory (a symbolic link is refused)"
        ));
    }
    if metadata.uid() != server_uid() {
        return Err(format!(
            "the server data directory {shown} belongs to uid {}, but the server runs as uid \
             {}. Fix: chown {} {shown}",
            metadata.uid(),
            server_uid(),
            server_uid()
        ));
    }
    let mode = metadata.mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "the server data directory {shown} can be written by other accounts (mode \
             {mode:03o}). Fix: chmod go-w {shown}"
        ));
    }
    Ok(())
}

/// File mode, restart, migration and refusal checks.
#[cfg(test)]
#[path = "key_file_tests.rs"]
mod tests;
