//! Read-only pre-update inventory of explicitly narrowed D216 mesh pairs.

use infraternal_plugin_mesh::store::Store;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::{
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    time::Duration,
};

#[tokio::main(flavor = "current_thread")]
/// Read the current server's rules through a kernel-protected source path.
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let [path]: [PathBuf; 1] = std::env::args_os()
        .skip(1)
        .map(PathBuf::from)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "Usage: narrowed_pairs /path/to/infraternal.sqlite")?;
    let path = checked_source(&path)?;
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .read_only(true)
                .busy_timeout(Duration::from_secs(5))
                .pragma("query_only", "ON"),
        )
        .await
        .map_err(|error| format!("Could not open the read-only SQLite snapshot. Keep the server and its WAL sidecars available. {error}"))?;
    let rows = Store::new(pool)
        .narrowed_pairs_before_update()
        .await
        .map_err(|error| format!("Could not read mesh access ({error:?})."))?;
    println!("{}", serde_json::to_string_pretty(&rows)?);
    Ok(())
}

/// Check the SQLite header without giving SQLite a chance to open sidecars.
/// A read-only mount closes the race between checking names and SQLite opening them.
fn checked_source(path: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = path.canonicalize()?;
    let directory = path.parent().ok_or("The source has no parent directory.")?;
    require_read_only_mount(directory)?;
    require_read_only_mount(&path)?;
    let mut file = fs::File::open(&path)?;
    let mut header = [0; 20];
    file.read_exact(&mut header)?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err("The source is not a SQLite database.".into());
    }
    if header[18..20] == [2, 2] {
        for suffix in ["-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            let sidecar = Path::new(&name);
            if !fs::symlink_metadata(sidecar).is_ok_and(|entry| entry.is_file()) {
                return Err(format!("The WAL source needs an existing regular {suffix} file. Keep the server running.").into());
            }
            require_read_only_mount(sidecar)?;
        }
    }
    Ok(path)
}

#[cfg(unix)]
/// Require the kernel to refuse writes even if a sidecar vanishes at open.
fn require_read_only_mount(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use nix::sys::statvfs::{FsFlags, statvfs};
    if statvfs(path)?.flags().contains(FsFlags::ST_RDONLY) {
        return Ok(());
    }
    Err(
        "Open the source through a read-only filesystem mount. See the Mesh rollout instructions."
            .into(),
    )
}

#[cfg(not(unix))]
/// Refuse to inspect a source where this command cannot verify the mount.
fn require_read_only_mount(_: &Path) -> Result<(), Box<dyn std::error::Error>> {
    Err("Run this command on a Unix host with a read-only filesystem mount.".into())
}
