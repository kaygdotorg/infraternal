//! Check what a reader can see across host boundaries and snapshot updates.

use super::{Event, Group, Store};
use infraternal_db::Error;
use std::time::Duration;
use uuid::Uuid;

/// Replacing one machine's snapshot removes its old groups and leaves other machines alone.
#[tokio::test]
async fn replacement_is_scoped_to_one_machine() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("summary.sqlite"))
        .await
        .unwrap();
    let one = Uuid::from_u128(1);
    let two = Uuid::from_u128(2);
    let pending = Group {
        event: Event::ServiceFailed,
        repeat: 2,
    };
    store.replace(one, 1_000, vec![pending]).await.unwrap();
    store.replace(two, 1_000, vec![pending]).await.unwrap();
    store.replace(one, 1_001, Vec::new()).await.unwrap();

    assert_eq!(
        store.search(one, "failed", 1_001).await.unwrap(),
        Vec::<Group>::new()
    );
    assert_eq!(store.search(two, "failed", 1_001).await.unwrap(), [pending]);
}

/// A retry or a source message delayed by the network cannot overwrite newer state.
#[tokio::test]
async fn delayed_snapshot_cannot_replace_newer_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("summary.sqlite"))
        .await
        .unwrap();
    let machine = Uuid::from_u128(1);
    let group = Group {
        event: Event::ServiceFailed,
        repeat: 5,
    };
    store.replace(machine, 1_001, vec![group]).await.unwrap();
    store.replace(machine, 1_000, Vec::new()).await.unwrap();

    assert_eq!(
        store.search(machine, "service", 1_002).await.unwrap(),
        [group]
    );
}

/// A disconnected machine's last summary ages out at the 15-minute window.
#[tokio::test]
async fn stale_summaries_are_hidden_from_search() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("summary.sqlite"))
        .await
        .unwrap();
    let machine = Uuid::from_u128(1);
    let group = Group {
        event: Event::ServiceFailed,
        repeat: 8,
    };
    store.replace(machine, 1_000, vec![group]).await.unwrap();

    assert_eq!(
        store.search(machine, "service", 1_900).await.unwrap(),
        Vec::<Group>::new()
    );
}

/// A search can read committed groups even while the writer holds a transaction open.
#[tokio::test]
async fn search_runs_while_a_write_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("summary.sqlite"))
        .await
        .unwrap();
    let machine = Uuid::from_u128(1);
    let group = Group {
        event: Event::ServiceFailed,
        repeat: 8,
    };
    store.replace(machine, 1_000, vec![group]).await.unwrap();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let db = store.db.clone();
    let writer = tokio::spawn(async move {
        db.write(move |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok::<_, Error>(())
        })
        .await
    });
    entered_rx.await.unwrap();
    let search = tokio::time::timeout(
        Duration::from_secs(1),
        store.search(machine, "failed", 1_001),
    )
    .await;
    release_tx.send(()).unwrap();
    writer.await.unwrap().unwrap();

    assert_eq!(search.unwrap().unwrap(), [group]);
}

/// Fill the private fixture mount, then free space and retry the same snapshot.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "run in a private 1 MiB tmpfs using J1532_FULL_STORE_ROOT"]
async fn fresh_snapshot_can_be_retried_after_sqlite_reports_disk_full() {
    use super::Snapshot;
    use infraternal_db::rusqlite::ErrorCode;
    use std::io::{ErrorKind, Write};

    let root = std::env::var_os("J1532_FULL_STORE_ROOT").expect("private tmpfs fixture");
    let dir = tempfile::tempdir_in(root).unwrap();
    let store = Store::open(dir.path().join("summary.sqlite"))
        .await
        .unwrap();
    let filler = dir.path().join("fill");
    let mut file = std::fs::File::create(&filler).unwrap();
    // A missing or incorrectly sized mount can never fill a shared disk.
    let full = (0..512).find_map(|_| file.write_all(&[0_u8; 4096]).err());
    assert_eq!(full.map(|error| error.kind()), Some(ErrorKind::StorageFull));
    drop(file);

    let snapshot = Snapshot {
        captured: 1_000,
        groups: vec![Group {
            event: Event::ServiceFailed,
            repeat: 7,
        }],
    };
    let machine = Uuid::from_u128(1);
    let failed = store.replace_recent(machine, snapshot.clone(), 1_001).await;
    let sqlite = match failed {
        Err(super::Error::Sqlite(error) | super::Error::Database(Error::Sqlite(error))) => error,
        result => panic!("expected SQLite to report a full disk: {result:?}"),
    };
    assert_eq!(sqlite.sqlite_error_code(), Some(ErrorCode::DiskFull));
    assert_eq!(
        store.search(machine, "failed", 1_001).await.unwrap(),
        [] as [Group; 0],
    );

    std::fs::remove_file(filler).unwrap();
    store
        .replace_recent(machine, snapshot.clone(), 1_002)
        .await
        .unwrap();
    store
        .replace_recent(machine, snapshot.clone(), 1_003)
        .await
        .unwrap();
    assert_eq!(
        store.search(machine, "failed", 1_003).await.unwrap(),
        snapshot.groups
    );
}

/// A withdrawal after submission but before the writer starts refuses the update.
#[tokio::test]
async fn queued_summary_checks_authority_when_the_writer_starts() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Poll,
    };

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("summary.sqlite"))
        .await
        .unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let db = store.db.clone();
    let blocking = tokio::spawn(async move {
        db.write(move |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok::<_, Error>(())
        })
        .await
    });
    entered_rx.await.unwrap();
    let source = Uuid::from_u128(1);
    let valid = Arc::new(AtomicBool::new(true));
    let live = Arc::clone(&valid);
    let mut pending = std::pin::pin!(store.replace_recent_if(
        source,
        super::Snapshot {
            captured: 1_000,
            groups: vec![Group {
                event: Event::ServiceFailed,
                repeat: 4
            }],
        },
        1_001,
        move || live.load(Ordering::Acquire),
    ));
    std::future::poll_fn(|cx| {
        assert!(pending.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    valid.store(false, Ordering::Release);
    release_tx.send(()).unwrap();
    blocking.await.unwrap().unwrap();
    assert!(matches!(pending.await, Err(super::Error::AuthorityEnded)));
    assert_eq!(
        store.search(source, "failed", 1_001).await.unwrap(),
        [] as [Group; 0],
    );
}
