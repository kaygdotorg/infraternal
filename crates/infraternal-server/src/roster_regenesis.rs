//! `infraternal server roster regenesis`: ask for a deliberate roster re-genesis (#801 U5,
//! owner R1 (a)).
//!
//! When the only admin lost every passkey and recovered the account, nobody holds an admin key
//! of the signed roster any more, so the deployment starts a new roster. This module does the
//! server side of that step, run by the CLI as root on the server host:
//!
//! 1. **Refuse while the server runs.** The one rule: if anything accepts a connection on the
//!    server's control socket (`<data>/restart/control.sock`), the command changes nothing and
//!    asks for the service to be stopped. The keeper folder is open in a running server, and
//!    the marker must be read by a fresh start.
//! 2. **Move the keeper folder aside**, never delete it: `<data>/roster-keeper` becomes
//!    `<data>/roster-keeper.regenesis-<UTC stamp>`, so the old roster stays on disk for an
//!    operator to inspect.
//! 3. **Mark the re-genesis** in the server database in one transaction: drop any kept genesis
//!    deployment and keeper (`roster_genesis_deployment`) and write the one-row marker
//!    (`roster_regenesis_requested`).
//!
//! At the next admin sign-in the server draws a new deployment and keeper, tells its own host's
//! infraternal agent to drop its old roster once (`roster.genesis_reset`), and offers the new
//! genesis. Remote hosts keep the old roster and come back with `infraternal up --rejoin`
//! (join link §9). Running the command again before that sign-in is harmless: there
//! is no keeper folder left to move, and the marker is written again.
//!
//! The command is destructive, so it has a dry run ([`preview`]): every refusal above is
//! checked the same way, the database is opened read-only, and the answer says where the
//! keeper folder would go. Nothing is moved and no row changes.

use std::path::{Path, PathBuf};

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

/// The keeper folder's name in the data folder (as the server opens it).
pub const KEEPER_FOLDER: &str = "roster-keeper";

/// What the command did, or for [`preview`] what it would do.
#[derive(Debug, PartialEq, Eq)]
pub struct Requested {
    /// Where the old keeper folder went (or would go), when there was one.
    pub moved_to: Option<PathBuf>,
}

/// Whether a run changes anything.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The dry run: check everything, change nothing.
    Preview,
    /// The real run: move the folder and write the marker.
    Apply,
}

/// Why the command changed nothing (or, for [`RegenesisError::Mark`], only moved the folder).
#[derive(Debug)]
pub enum RegenesisError {
    /// Something answers on the server's control socket: the server is running.
    Running,
    /// The data folder has no server database.
    NoDatabase,
    /// The database predates this command: the server has not run this version yet.
    OldDatabase,
    /// The folder for the old keeper already exists.
    Occupied(PathBuf),
    /// Moving the keeper folder failed.
    Move(std::io::Error),
    /// Writing the marker failed (the keeper folder may already be moved; running again
    /// writes it).
    Mark(sqlx::Error),
}

/// Ask for a re-genesis of the server whose data folder is `data`; see the module docs.
/// `now` is the Unix second written with the marker, `stamp` the UTC stamp in the moved
/// folder's name. The caller checks that it runs as root.
///
/// # Errors
/// See [`RegenesisError`].
pub async fn request(data: &Path, now: i64, stamp: &str) -> Result<Requested, RegenesisError> {
    run(data, now, stamp, Mode::Apply).await
}

/// The dry run of [`request`]: the same refusals, in the same order, and where the keeper
/// folder would be moved, with nothing changed. The database is opened read-only.
///
/// # Errors
/// See [`RegenesisError`]; `Move` and `Mark` mean the check itself could not run.
pub async fn preview(data: &Path, stamp: &str) -> Result<Requested, RegenesisError> {
    run(data, 0, stamp, Mode::Preview).await
}

/// [`request`] or [`preview`], by `mode`.
async fn run(data: &Path, now: i64, stamp: &str, mode: Mode) -> Result<Requested, RegenesisError> {
    if std::os::unix::net::UnixStream::connect(data.join("restart/control.sock")).is_ok() {
        return Err(RegenesisError::Running);
    }
    let database = data.join("infraternal.sqlite");
    let owner = std::fs::symlink_metadata(&database)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .ok_or(RegenesisError::NoDatabase)?;
    // Opened without creating or migrating anything: the server owns its schema.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&database)
                .create_if_missing(false)
                .read_only(mode == Mode::Preview)
                .foreign_keys(true),
        )
        .await
        .map_err(RegenesisError::Mark)?;
    let result = mark(&pool, data, now, stamp, mode).await;
    pool.close().await;
    if mode == Mode::Apply {
        match_owner(&database, &owner);
    }
    result
}

/// Steps 2 and 3 of the module docs, with the database open; [`Mode::Preview`] stops after
/// the checks.
async fn mark(
    pool: &sqlx::SqlitePool,
    data: &Path,
    now: i64,
    stamp: &str,
    mode: Mode,
) -> Result<Requested, RegenesisError> {
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='roster_regenesis_requested')",
    )
    .fetch_one(pool)
    .await
    .map_err(RegenesisError::Mark)?;
    if !known {
        return Err(RegenesisError::OldDatabase);
    }
    let keeper = data.join(KEEPER_FOLDER);
    let moved_to = if keeper.exists() {
        let aside = data.join(format!("{KEEPER_FOLDER}.regenesis-{stamp}"));
        if aside.exists() {
            return Err(RegenesisError::Occupied(aside));
        }
        if mode == Mode::Preview {
            return Ok(Requested {
                moved_to: Some(aside),
            });
        }
        std::fs::rename(&keeper, &aside).map_err(RegenesisError::Move)?;
        Some(aside)
    } else {
        None
    };
    if mode == Mode::Preview {
        return Ok(Requested { moved_to });
    }
    let mut tx = pool.begin().await.map_err(RegenesisError::Mark)?;
    clear_genesis_state(&mut tx)
        .await
        .map_err(RegenesisError::Mark)?;
    sqlx::query("INSERT INTO roster_regenesis_requested(singleton,requested_at) VALUES(1,?)")
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(RegenesisError::Mark)?;
    tx.commit().await.map_err(RegenesisError::Mark)?;
    Ok(Requested { moved_to })
}

/// Drop the temporary genesis rows and overwrite the keeper seed before
/// freeing its row. The caller commits these writes as one transaction.
pub(crate) async fn clear_genesis_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
) -> Result<(), sqlx::Error> {
    for statement in [
        "UPDATE roster_genesis_deployment SET keeper_seed=zeroblob(length(keeper_seed))",
        "DELETE FROM roster_genesis_deployment",
        "DELETE FROM roster_regenesis_requested",
    ] {
        sqlx::query(statement).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Give database side files this root command may have created (`-wal`, `-shm`) the
/// database's own owner, so a server running as another account can still open them.
fn match_owner(database: &Path, owner: &std::fs::Metadata) {
    use nix::unistd::{Gid, Uid, fchown};
    use std::os::unix::fs::MetadataExt as _;
    for suffix in ["-wal", "-shm"] {
        let mut side = database.as_os_str().to_owned();
        side.push(suffix);
        let side = PathBuf::from(side);
        if let Ok(file) = open_root_side_file(&side) {
            let _ = fchown(
                &file,
                Some(Uid::from_raw(owner.uid())),
                Some(Gid::from_raw(owner.gid())),
            );
        }
    }
}

/// Open only a root-owned regular side file. The caller changes the opened
/// inode itself so a later path replacement cannot change the target.
fn open_root_side_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.nlink() != 1 {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

/// The command's rules, against a real migrated database in a temporary data folder.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A data folder with a migrated server database, a kept genesis deployment and a keeper
    /// folder.
    async fn data_folder() -> infraternal_test_support::SocketTempDir {
        let dir = infraternal_test_support::SocketTempDir::new("regen").unwrap();
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("infraternal.sqlite"))
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        crate::auth::Auth::new(
            pool.clone(),
            "auth.example.test",
            "https://auth.example.test",
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO roster_genesis_deployment(singleton,deployment,keeper_delegation,keeper_seed,chosen_at)
             VALUES(1,?,?,?,1)",
        )
        .bind([1u8; 32].as_slice())
        .bind([2u8; 16].as_slice())
        .bind([3u8; 64].as_slice())
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
        std::fs::create_dir(dir.path().join(KEEPER_FOLDER)).unwrap();
        std::fs::write(dir.path().join(KEEPER_FOLDER).join("keeper.sqlite"), b"old").unwrap();
        dir
    }

    /// Count the records of the retained deployment.
    const DEPLOYMENTS: &str = "SELECT COUNT(*) FROM roster_genesis_deployment";
    /// Count the records that mark a deliberate re-genesis.
    const MARKERS: &str = "SELECT COUNT(*) FROM roster_regenesis_requested";

    /// Run a fixture's static count query against the folder's database.
    async fn rows(dir: &Path, statement: &'static str) -> i64 {
        let pool = SqlitePoolOptions::new()
            .connect_with(SqliteConnectOptions::new().filename(dir.join("infraternal.sqlite")))
            .await
            .unwrap();
        let count = sqlx::query_scalar(statement)
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        count
    }

    /// The keeper folder moves aside with the stamp, the kept deployment goes, the marker is
    /// written; a second run moves nothing and keeps one marker.
    #[tokio::test]
    async fn it_moves_the_keeper_aside_and_marks_the_regenesis() {
        let dir = data_folder().await;
        let done = request(dir.path(), 1_800_000_000, "20270115-101500")
            .await
            .unwrap();
        let moved = dir.path().join("roster-keeper.regenesis-20270115-101500");
        assert_eq!(done.moved_to.as_deref(), Some(moved.as_path()));
        assert_eq!(std::fs::read(moved.join("keeper.sqlite")).unwrap(), b"old");
        assert!(!dir.path().join(KEEPER_FOLDER).exists());
        assert_eq!(rows(dir.path(), DEPLOYMENTS).await, 0);
        assert_eq!(rows(dir.path(), MARKERS).await, 1);

        let again = request(dir.path(), 1_800_000_100, "20270115-101640")
            .await
            .unwrap();
        assert_eq!(again.moved_to, None);
        assert_eq!(rows(dir.path(), MARKERS).await, 1);
    }

    /// The dry run names where the keeper folder would go and changes nothing: the folder
    /// stays, the kept deployment stays, no marker. Its refusals match the real run's.
    #[tokio::test]
    async fn the_dry_run_checks_everything_and_changes_nothing() {
        let dir = data_folder().await;
        let seen = preview(dir.path(), "20270115-101500").await.unwrap();
        let aside = dir.path().join("roster-keeper.regenesis-20270115-101500");
        assert_eq!(seen.moved_to.as_deref(), Some(aside.as_path()));
        assert!(!aside.exists());
        assert!(dir.path().join(KEEPER_FOLDER).exists());
        assert_eq!(rows(dir.path(), DEPLOYMENTS).await, 1);
        assert_eq!(rows(dir.path(), MARKERS).await, 0);

        std::fs::create_dir(&aside).unwrap();
        assert!(matches!(
            preview(dir.path(), "20270115-101500").await,
            Err(RegenesisError::Occupied(_))
        ));
        let empty = infraternal_test_support::SocketTempDir::new("regen").unwrap();
        assert!(matches!(
            preview(empty.path(), "20270115-101500").await,
            Err(RegenesisError::NoDatabase)
        ));
    }

    /// Side-file repair never opens the target of a planted link.
    #[test]
    fn side_file_repair_leaves_symlinks_untouched() {
        use std::os::unix::fs::{MetadataExt as _, symlink};
        let dir = infraternal_test_support::SocketTempDir::new("regen").unwrap();
        let database = dir.path().join("infraternal.sqlite");
        let target = dir.path().join("unrelated");
        std::fs::write(&database, b"database").unwrap();
        std::fs::write(&target, b"unrelated").unwrap();
        let before = std::fs::metadata(&target).unwrap();
        let sides =
            ["infraternal.sqlite-wal", "infraternal.sqlite-shm"].map(|name| dir.path().join(name));
        for side in &sides {
            symlink(&target, side).unwrap();
            assert_eq!(
                open_root_side_file(side).unwrap_err().raw_os_error(),
                Some(nix::libc::ELOOP)
            );
        }
        match_owner(&database, &std::fs::metadata(&database).unwrap());
        let after = std::fs::metadata(&target).unwrap();
        assert_eq!((before.uid(), before.gid()), (after.uid(), after.gid()));
        for side in &sides {
            assert_eq!(std::fs::read_link(side).unwrap(), target);
        }
    }

    /// Anything answering on the control socket means a running server: nothing changes.
    #[tokio::test]
    async fn it_refuses_while_the_server_answers_its_control_socket() {
        let dir = data_folder().await;
        std::fs::create_dir(dir.path().join("restart")).unwrap();
        let _listener =
            std::os::unix::net::UnixListener::bind(dir.path().join("restart/control.sock"))
                .unwrap();
        assert!(matches!(
            request(dir.path(), 1_800_000_000, "20270115-101500").await,
            Err(RegenesisError::Running)
        ));
        assert!(dir.path().join(KEEPER_FOLDER).exists());
        assert_eq!(rows(dir.path(), DEPLOYMENTS).await, 1);
        assert_eq!(rows(dir.path(), MARKERS).await, 0);
    }

    /// A socket file nobody answers on (a stopped server) does not block the command.
    #[tokio::test]
    async fn a_stale_control_socket_is_not_a_running_server() {
        let dir = data_folder().await;
        std::fs::create_dir(dir.path().join("restart")).unwrap();
        drop(
            std::os::unix::net::UnixListener::bind(dir.path().join("restart/control.sock"))
                .unwrap(),
        );
        assert!(
            request(dir.path(), 1_800_000_000, "20270115-101500")
                .await
                .is_ok()
        );
    }

    /// No database, or a taken destination folder, changes nothing.
    #[tokio::test]
    async fn it_refuses_without_a_database_or_with_a_taken_folder() {
        let empty = infraternal_test_support::SocketTempDir::new("regen").unwrap();
        assert!(matches!(
            request(empty.path(), 1_800_000_000, "20270115-101500").await,
            Err(RegenesisError::NoDatabase)
        ));
        let dir = data_folder().await;
        std::fs::create_dir(dir.path().join("roster-keeper.regenesis-20270115-101500")).unwrap();
        assert!(matches!(
            request(dir.path(), 1_800_000_000, "20270115-101500").await,
            Err(RegenesisError::Occupied(_))
        ));
        assert!(dir.path().join(KEEPER_FOLDER).exists());
        assert_eq!(rows(dir.path(), MARKERS).await, 0);
    }
}
