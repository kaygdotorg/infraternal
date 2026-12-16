//! Exercise the pre-update command against real read-only mounts and live SQLite WAL files.
#![cfg(all(feature = "server", target_os = "linux"))]
#![allow(clippy::unwrap_used)]

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
};

/// Record entry names, owner IDs, modes and sizes for the no-write proof.
fn listing(dir: &Path) -> Vec<(String, u32, u32, u32, u64)> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let stat = entry.metadata().unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                stat.uid(),
                stat.gid(),
                stat.mode(),
                stat.size(),
            )
        })
        .collect();
    names.sort();
    names
}

/// The running writer keeps the committed grant in its WAL while the auditor
/// reads through a private mount. The offline fixture lacks both sidecars.
#[tokio::test]
#[ignore = "Requires Linux user namespaces and a built narrowed_pairs example"]
async fn audit_reads_live_wal_without_touching_source_entries() {
    // The privileged gate builds Cargo examples beside its test binaries.
    let executable = std::env::var_os("NARROWED_PAIRS_BIN").map_or_else(
        || {
            PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
                .join("debug/examples/narrowed_pairs")
        },
        PathBuf::from,
    );
    let root = std::env::temp_dir().join("audit-wal");
    fs::create_dir(&root).unwrap();
    for running in [true, false] {
        let folder = root.join(if running { "live" } else { "stopped" });
        fs::create_dir(&folder).unwrap();
        let path = folder.join("infraternal.sqlite");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .pragma("wal_autocheckpoint", "0"),
            )
            .await
            .unwrap();
        sqlx::migrate!("../../infraternal-server/migrations")
            .run(&pool)
            .await
            .unwrap();
        // Only this private fixture is checkpointed. The live grant is added after it.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&pool)
            .await
            .unwrap();
        // The server node is the server's own device, the host the server agent mark names
        // (#1116); the builder is another host of the same owner, so the starter connects them.
        crate::server_device::mark_device(&pool, crate::server_device::SERVER_DEVICE)
            .await
            .unwrap();
        sqlx::raw_sql(
            r#"
            INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at)
            VALUES(X'02020202020202020202020202020202','owner','rootful',0,1);
            INSERT INTO mesh_nodes(id,name,public_key,dataplane_host)
            VALUES(1,'coordinator',randomblob(32),'5e7e0000-0000-4000-8000-000000000001'),
                  (2,'builder',randomblob(32),'02020202020202020202020202020202');
            UPDATE mesh_dataplane SET default_policy='allow';
            INSERT INTO mesh_grants(name,from_kind,from_value,to_kind,to_value,both_ways,ports_json)
            VALUES('web','node','2','node','1',0,'{"Ports":[{"protocol":"Tcp","number":443}]}');
        "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        if running {
            assert!(
                fs::metadata(folder.join("infraternal.sqlite-wal"))
                    .unwrap()
                    .len()
                    > 0
            );
        } else {
            pool.close().await;
        }

        let before = listing(&folder);
        let unmounted = Command::new(&executable).arg(&path).output().unwrap();
        assert!(!unmounted.status.success());
        let error = String::from_utf8_lossy(&unmounted.stderr);
        assert!(error.contains("read-only filesystem mount"), "{error}");
        assert_eq!(before, listing(&folder));
        let result = Command::new("unshare")
            .args(["-Ur", "--mount", "--propagation", "private", "sh", "-eu", "-c",
                "mount --bind \"$2\" \"$2\"; mount -o remount,bind,ro \"$2\"; exec \"$1\" \"$2/infraternal.sqlite\"", "sh"])
            .arg(&executable).arg(&folder).output().unwrap();
        let after = listing(&folder);
        println!("running={running} before={before:?} after={after:?}");
        assert_eq!(before, after);
        if running {
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let result: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(result[0]["from_id"], 2);
            assert_eq!(result[0]["to_id"], 1);
            assert_eq!(result[0]["ports"][0]["number"], 443);
        } else {
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(!result.status.success());
            assert!(
                error.contains("needs an existing regular -wal file"),
                "{error}"
            );
        }
        pool.close().await;
    }
    fs::remove_dir_all(root).unwrap();
}
