//! Small durable-file helpers shared by the pin store and the keeper.
//!
//! Both keep security state on disk, so both need the same three things:
//! owner-only files and directories, writes that are either complete or
//! absent after a crash (temporary file, sync, rename, directory sync), and
//! a directory sync after a rename.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Write `bytes` to `dir/name` through a synced temporary file and rename,
/// so readers see either the old or the new content, never a torn file.
///
/// # Errors
///
/// Any I/O error; the old file is then unchanged.
pub(crate) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    {
        let mut file = private_file(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, dir.join(name))?;
    sync_dir(dir)
}

/// Create or truncate a file readable only by its owner.
///
/// # Errors
///
/// Any I/O error from opening the file.
pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Create a directory (and parents) with owner-only access.
///
/// # Errors
///
/// Any I/O error from creating it.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Sync a directory so a rename inside it survives power loss.
///
/// # Errors
///
/// Any I/O error from opening or syncing it.
// Without unix (the browser build) there is nothing to sync, but the signature stays shared.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
