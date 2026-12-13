//! Behaviour tests for the writer queue and the readers (D379, #473).
//!
//! The writer is held busy with a "gate" job where a test needs jobs to wait in
//! the queue. Futures are polled once by hand to put a job in the queue
//! without waiting for its result: one poll is enough for the send to finish
//! when the queue has room.
use crate::{Database, Error, Options};
use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

/// A fresh directory under the system temp dir, removed on drop.
pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    /// Create a new empty directory whose name is unique in this process.
    pub(crate) fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "infraternal-db-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// The database file inside this directory.
    pub(crate) fn db(&self) -> PathBuf {
        self.0.join("test.sqlite")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The error type test closures use: a pool error, or a deliberate refusal.
#[derive(Debug)]
enum TestError {
    Db(Error),
    Refused,
}

impl From<Error> for TestError {
    fn from(error: Error) -> Self {
        Self::Db(error)
    }
}

impl From<rusqlite::Error> for TestError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Db(Error::Sqlite(error))
    }
}

/// Poll a future exactly once with a waker that does nothing.
fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let mut context = Context::from_waker(Waker::noop());
    future.poll(&mut context)
}

/// Upper bound for any single wait in these tests, so a bug fails instead of hanging.
const PATIENCE: Duration = Duration::from_secs(20);

/// Open a pool on a fresh file with table `t(id INTEGER PRIMARY KEY, v INTEGER)`.
async fn setup(label: &str, options: Options) -> (TempDir, Database) {
    let dir = TempDir::new(label);
    let db = Database::open(dir.db(), options).await.unwrap();
    db.write(|tx| {
        tx.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER NOT NULL)")?;
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    (dir, db)
}

/// Every value in `t`, in insertion (rowid) order, read on a reader.
async fn values(db: &Database) -> Vec<i64> {
    db.read(|tx| {
        let mut statement = tx.prepare("SELECT v FROM t ORDER BY id")?;
        let rows = statement
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        Ok::<_, Error>(rows)
    })
    .await
    .unwrap()
}

/// Occupy the writer until the returned sender is dropped or sent to.
/// Returns once the gate job is running (so it is no longer in the queue).
async fn gate_writer(db: &Database) -> (mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (release, wait) = mpsc::channel::<()>();
    let (started, is_started) = tokio::sync::oneshot::channel::<()>();
    let gate_db = db.clone();
    let handle = tokio::spawn(async move {
        gate_db
            .write(move |_| {
                let _ = started.send(());
                let _ = wait.recv_timeout(PATIENCE);
                Ok::<_, Error>(())
            })
            .await
            .unwrap();
    });
    tokio::time::timeout(PATIENCE, is_started)
        .await
        .unwrap()
        .unwrap();
    (release, handle)
}

/// What a generated write job does.
#[derive(Clone, Copy, Debug)]
enum Step {
    Commit,
    Fail,
    Panic,
}

/// Small deterministic generator for the property test (no extra crate).
struct XorShift(u64);

impl XorShift {
    /// The next pseudo-random value (xorshift64).
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Property: for any mix of committing, failing and panicking writes queued
/// behind a busy writer, the committed rows appear in exactly the order the
/// writes were queued, failed and panicked writes leave no rows, and each
/// caller gets its own outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_apply_in_queue_order_and_failures_leave_nothing() {
    for seed in 1..=24_u64 {
        let (_dir, db) = setup("order", Options::default()).await;
        let mut rng = XorShift(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let steps: Vec<Step> = (0..40)
            .map(|_| match rng.next() % 5 {
                0 => Step::Fail,
                1 => Step::Panic,
                _ => Step::Commit,
            })
            .collect();
        let (release, gate) = gate_writer(&db).await;
        let mut futures = Vec::new();
        for (value, step) in steps.iter().copied().enumerate() {
            let value = i64::try_from(value).unwrap();
            let mut future = Box::pin(db.write(move |tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [value])?;
                match step {
                    Step::Commit => Ok(value),
                    Step::Fail => Err(TestError::Refused),
                    Step::Panic => panic!("closure {value} panicked"),
                }
            }));
            assert!(
                poll_once(future.as_mut()).is_pending(),
                "seed {seed}: job {value} must wait behind the gate"
            );
            futures.push(future);
        }
        release.send(()).unwrap();
        gate.await.unwrap();
        let mut expected = Vec::new();
        for (value, (step, future)) in steps.iter().zip(futures).enumerate() {
            let value = i64::try_from(value).unwrap();
            let outcome = tokio::time::timeout(PATIENCE, future).await.unwrap();
            match (step, outcome) {
                (Step::Commit, Ok(got)) => {
                    assert_eq!(got, value);
                    expected.push(value);
                }
                (Step::Fail, Err(TestError::Refused)) => {}
                (Step::Panic, Err(TestError::Db(Error::Panicked(message)))) => {
                    assert_eq!(message, format!("closure {value} panicked"));
                }
                (step, other) => panic!("seed {seed}: job {value} ({step:?}) returned {other:?}"),
            }
        }
        assert_eq!(values(&db).await, expected, "seed {seed}");
    }
}

/// A write whose caller is gone before it reaches the writer never runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_cancelled_in_the_queue_never_runs() {
    let (_dir, db) = setup("cancel-queued", Options::default()).await;
    let (release, gate) = gate_writer(&db).await;
    let mut cancelled = Box::pin(db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
        Ok::<_, Error>(())
    }));
    assert!(poll_once(cancelled.as_mut()).is_pending());
    drop(cancelled);
    let mut kept = Box::pin(db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (2)", [])?;
        Ok::<_, Error>(())
    }));
    assert!(poll_once(kept.as_mut()).is_pending());
    release.send(()).unwrap();
    gate.await.unwrap();
    kept.await.unwrap();
    assert_eq!(values(&db).await, vec![2]);
}

/// A write whose caller leaves while it runs still finishes as one
/// transaction: all of its statements commit, none are lost half-way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_cancelled_while_running_commits_whole() {
    let (_dir, db) = setup("cancel-running", Options::default()).await;
    let (started, is_started) = tokio::sync::oneshot::channel::<()>();
    let (proceed, wait) = mpsc::channel::<()>();
    let writer_db = db.clone();
    let task = tokio::spawn(async move {
        writer_db
            .write(move |tx| {
                tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
                let _ = started.send(());
                let _ = wait.recv_timeout(PATIENCE);
                tx.execute("INSERT INTO t (v) VALUES (2)", [])?;
                Ok::<_, Error>(())
            })
            .await
    });
    tokio::time::timeout(PATIENCE, is_started)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    proceed.send(()).unwrap();
    // The next write queues behind the cancelled one, so once it returns the
    // cancelled transaction has finished.
    db.write(|_| Ok::<_, Error>(())).await.unwrap();
    assert_eq!(values(&db).await, vec![1, 2]);
}

/// A panic inside a write rolls back its statements, reaches the caller as
/// `Error::Panicked`, and the writer keeps serving later writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_write_rolls_back_and_writer_survives() {
    let (_dir, db) = setup("panic", Options::default()).await;
    let outcome = db
        .write(|tx| -> Result<(), Error> {
            tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
            panic!("boom");
        })
        .await;
    assert!(
        matches!(outcome, Err(Error::Panicked(ref message)) if message == "boom"),
        "{outcome:?}"
    );
    db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (2)", [])?;
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    assert_eq!(values(&db).await, vec![2]);
}

/// A panic inside a read reaches the caller and the reader keeps serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_read_is_contained() {
    let (_dir, db) = setup(
        "panic-read",
        Options {
            readers: 1,
            ..Options::default()
        },
    )
    .await;
    let outcome = db
        .read(|_| -> Result<(), Error> { panic!("read boom") })
        .await;
    assert!(
        matches!(outcome, Err(Error::Panicked(ref message)) if message == "read boom"),
        "{outcome:?}"
    );
    assert_eq!(values(&db).await, Vec::<i64>::new());
}

/// A full queue makes callers wait instead of buffering without bound; a
/// caller that gives up while waiting for room leaves nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_write_queue_waits_and_abandoned_waiters_leave_nothing() {
    let (_dir, db) = setup(
        "full",
        Options {
            write_queue: 2,
            ..Options::default()
        },
    )
    .await;
    let (release, gate) = gate_writer(&db).await;
    let insert = |value: i64| {
        db.write(move |tx| {
            tx.execute("INSERT INTO t (v) VALUES (?1)", [value])?;
            Ok::<_, Error>(())
        })
    };
    let mut first = Box::pin(insert(1));
    let mut second = Box::pin(insert(2));
    assert!(poll_once(first.as_mut()).is_pending());
    assert!(poll_once(second.as_mut()).is_pending());
    assert_eq!(db.queued_writes(), 2);
    // The queue holds two jobs, so the third caller waits for room...
    let mut third = Box::pin(insert(3));
    assert!(poll_once(third.as_mut()).is_pending());
    assert_eq!(db.queued_writes(), 2, "a full queue must not grow");
    // ...and when it gives up, its job was never queued.
    drop(third);
    assert_eq!(db.queued_writes(), 2);
    release.send(()).unwrap();
    gate.await.unwrap();
    first.await.unwrap();
    second.await.unwrap();
    // A later write proves the writer drained everything queued before it.
    insert(4).await.unwrap();
    assert_eq!(values(&db).await, vec![1, 2, 4]);
}

/// Every statement in one read sees the same snapshot, even when a write
/// commits between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_sees_one_snapshot_while_a_write_commits() {
    let (_dir, db) = setup("snapshot", Options::default()).await;
    db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    let (first_done, is_first_done) = tokio::sync::oneshot::channel::<()>();
    let (write_done, wait_write) = mpsc::channel::<()>();
    let reader_db = db.clone();
    let read = tokio::spawn(async move {
        reader_db
            .read(move |tx| {
                let before: i64 = tx.query_row("SELECT count(*) FROM t", [], |row| row.get(0))?;
                let _ = first_done.send(());
                let _ = wait_write.recv_timeout(PATIENCE);
                let after: i64 = tx.query_row("SELECT count(*) FROM t", [], |row| row.get(0))?;
                Ok::<_, Error>((before, after))
            })
            .await
    });
    tokio::time::timeout(PATIENCE, is_first_done)
        .await
        .unwrap()
        .unwrap();
    db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (2)", [])?;
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    write_done.send(()).unwrap();
    assert_eq!(read.await.unwrap().unwrap(), (1, 1));
    assert_eq!(values(&db).await, vec![1, 2]);
}

/// Readers do not wait for a running write and never see its uncommitted rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_skip_uncommitted_writes_without_waiting() {
    let (_dir, db) = setup("uncommitted", Options::default()).await;
    let (started, is_started) = tokio::sync::oneshot::channel::<()>();
    let (proceed, wait) = mpsc::channel::<()>();
    let writer_db = db.clone();
    let write = tokio::spawn(async move {
        writer_db
            .write(move |tx| {
                tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
                let _ = started.send(());
                let _ = wait.recv_timeout(PATIENCE);
                Ok::<_, Error>(())
            })
            .await
    });
    tokio::time::timeout(PATIENCE, is_started)
        .await
        .unwrap()
        .unwrap();
    // The write holds its transaction open; the read must still finish now.
    let seen = tokio::time::timeout(PATIENCE, values(&db)).await.unwrap();
    assert_eq!(seen, Vec::<i64>::new());
    proceed.send(()).unwrap();
    write.await.unwrap().unwrap();
    assert_eq!(values(&db).await, vec![1]);
}

/// A read closure cannot change data: its connection is `query_only`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readers_cannot_write() {
    let (_dir, db) = setup("query-only", Options::default()).await;
    let outcome = db
        .read(|tx| {
            tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
            Ok::<_, Error>(())
        })
        .await;
    assert!(matches!(outcome, Err(Error::Sqlite(_))), "{outcome:?}");
    assert_eq!(values(&db).await, Vec::<i64>::new());
}

/// Reads run on several threads at once: two reads that wait for each other
/// both finish (with one reader thread they would wait forever).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_run_in_parallel() {
    let (_dir, db) = setup(
        "parallel",
        Options {
            readers: 2,
            ..Options::default()
        },
    )
    .await;
    let barrier = std::sync::Arc::new(Barrier::new(2));
    let read = |barrier: std::sync::Arc<Barrier>| {
        db.read(move |_| {
            barrier.wait();
            Ok::<_, Error>(())
        })
    };
    let both = async { tokio::join!(read(barrier.clone()), read(barrier.clone())) };
    let (first, second) = tokio::time::timeout(PATIENCE, both).await.unwrap();
    first.unwrap();
    second.unwrap();
}

/// Every pragma the pool documents is in effect on the writer and the readers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pragmas_are_set_on_every_connection() {
    /// (`journal_mode`, `synchronous`, `foreign_keys`, `busy_timeout`, `cache_size`, `query_only`)
    type Pragmas = (String, i64, i64, i64, i64, i64);
    fn read_pragmas(tx: &rusqlite::Transaction<'_>) -> Result<Pragmas, Error> {
        let get = |name: &str| tx.pragma_query_value(None, name, |row| row.get::<_, i64>(0));
        Ok((
            tx.pragma_query_value(None, "journal_mode", |row| row.get(0))?,
            get("synchronous")?,
            get("foreign_keys")?,
            get("busy_timeout")?,
            get("cache_size")?,
            get("query_only")?,
        ))
    }
    let (_dir, db) = setup(
        "pragmas",
        Options {
            readers: 3,
            ..Options::default()
        },
    )
    .await;
    let writer = db.write(read_pragmas).await.unwrap();
    assert_eq!(writer, ("wal".to_owned(), 1, 1, 5000, -2000, 0));
    for _ in 0..12 {
        let reader = db.read(read_pragmas).await.unwrap();
        assert_eq!(reader, ("wal".to_owned(), 1, 1, 5000, -2000, 1));
    }
}

/// Foreign keys are enforced on the writer: a dangling reference is refused.
/// (The bundled SQLite also defaults them on; the pool sets the pragma anyway
/// so enforcement never depends on how SQLite was compiled.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_keys_are_enforced() {
    let (_dir, db) = setup("fk", Options::default()).await;
    let outcome = db
        .write(|tx| {
            tx.execute_batch(
                "CREATE TABLE parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE child (parent INTEGER NOT NULL REFERENCES parent(id));
                 INSERT INTO child (parent) VALUES (7);",
            )?;
            Ok::<_, Error>(())
        })
        .await;
    assert!(matches!(outcome, Err(Error::Sqlite(_))), "{outcome:?}");
}

/// The pool refuses a database that cannot use WAL instead of silently
/// running in a mode where reads and writes block each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_wal_database_is_refused() {
    let outcome = Database::open(":memory:", Options::default()).await;
    assert!(
        matches!(outcome, Err(Error::NotWal(ref mode)) if mode == "memory"),
        "{outcome:?}"
    );
}

/// Options that would make the pool useless are refused up front.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_options_are_refused() {
    let dir = TempDir::new("options");
    for options in [
        Options {
            readers: 0,
            ..Options::default()
        },
        Options {
            write_queue: 0,
            ..Options::default()
        },
        Options {
            read_queue: 0,
            ..Options::default()
        },
        Options {
            checkpoint_pages: 0,
            ..Options::default()
        },
        Options {
            checkpoint_limit_pages: 0,
            ..Options::default()
        },
        // A hard limit below the kick threshold would silently disable the
        // background checkpointer (J632 finding 4).
        Options {
            checkpoint_pages: 100,
            checkpoint_limit_pages: 99,
            ..Options::default()
        },
    ] {
        let outcome = Database::open(dir.db(), options).await;
        assert!(
            matches!(outcome, Err(Error::InvalidOptions(_))),
            "{outcome:?}"
        );
    }
}

/// Transaction control is refused inside closures, on the writer and on the
/// readers: every statement below fails to prepare with an authorization
/// error and leaves the pool's transaction as it was. So the writes around
/// the refused statements commit together when the closure returns `Ok`, and
/// the pool's own BEGIN/COMMIT/ROLLBACK keep working for the next job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transaction_control_is_refused_inside_closures() {
    const CONTROL: [&str; 8] = [
        "COMMIT",
        "END",
        "ROLLBACK",
        "BEGIN",
        "BEGIN IMMEDIATE",
        "SAVEPOINT stray",
        "RELEASE stray",
        "ROLLBACK TO stray",
    ];
    /// Whether `error` is SQLite's "not authorized" refusal.
    fn denied(error: &rusqlite::Error) -> bool {
        error.sqlite_error_code() == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
    }
    let (_dir, db) = setup("tx-control", Options::default()).await;
    db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
        for sql in CONTROL {
            let error = tx.execute_batch(sql).unwrap_err();
            assert!(denied(&error), "{sql}: {error:?}");
        }
        assert!(!tx.is_autocommit(), "the pool's transaction ended early");
        tx.execute("INSERT INTO t (v) VALUES (2)", [])?;
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    db.read(|tx| {
        for sql in CONTROL {
            let error = tx.execute_batch(sql).unwrap_err();
            assert!(denied(&error), "reader, {sql}: {error:?}");
        }
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    // A failed write still rolls back through the pool's own ROLLBACK.
    let outcome = db
        .write(|tx| {
            tx.execute("INSERT INTO t (v) VALUES (3)", [])?;
            Err::<(), _>(TestError::Refused)
        })
        .await;
    assert!(matches!(outcome, Err(TestError::Refused)), "{outcome:?}");
    assert_eq!(values(&db).await, vec![1, 2]);
}

/// Connection settings are refused inside closures (J681, #473). Worker
/// connections outlive the job, so a closure that set `wal_autocheckpoint = 0`
/// would drop the pool's checkpoint hook for every later write, and
/// `query_only = 1` would turn every later write into "readonly database".
/// Reading a pragma stays allowed, and the writer keeps its own settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_settings_are_refused_inside_closures() {
    const SETTINGS: [&str; 6] = [
        "PRAGMA wal_autocheckpoint = 0",
        "PRAGMA query_only = 1",
        "PRAGMA busy_timeout = 0",
        "PRAGMA foreign_keys = OFF",
        "ATTACH DATABASE ':memory:' AS stray",
        "DETACH DATABASE stray",
    ];
    /// Whether `error` is SQLite's "not authorized" refusal.
    fn denied(error: &rusqlite::Error) -> bool {
        error.sqlite_error_code() == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
    }
    let (_dir, db) = setup("settings", Options::default()).await;
    db.write(|tx| {
        for sql in SETTINGS {
            let error = tx.execute_batch(sql).unwrap_err();
            assert!(denied(&error), "{sql}: {error:?}");
        }
        let auto: i64 = tx.pragma_query_value(None, "wal_autocheckpoint", |row| row.get(0))?;
        assert_eq!(auto, 0, "reading a pragma must still work");
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    db.read(|tx| {
        for sql in SETTINGS {
            let error = tx.execute_batch(sql).unwrap_err();
            assert!(denied(&error), "reader, {sql}: {error:?}");
        }
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    // The writer is unchanged: it can still write, and still hands
    // checkpoints to the checkpointer.
    db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (7)", [])?;
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    assert_eq!(values(&db).await, vec![7]);
}

/// Commits never checkpoint inline below the hard limit: the writer's
/// SQLite auto-checkpoint is replaced by the hook that kicks the checkpointer
/// thread, so `wal_autocheckpoint` reads 0 there (#473: the inline checkpoint
/// was the 1-task session-slide p999 stall). Readers never commit, so theirs
/// stays at SQLite's default and does nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writer_hands_checkpoints_to_the_checkpointer() {
    fn auto_checkpoint(tx: &rusqlite::Transaction<'_>) -> Result<i64, Error> {
        Ok(tx.pragma_query_value(None, "wal_autocheckpoint", |row| row.get(0))?)
    }
    let (_dir, db) = setup("ckpt-hook", Options::default()).await;
    assert_eq!(db.write(auto_checkpoint).await.unwrap(), 0);
}

/// Size of the file at `path`, or 0 when it does not exist.
fn file_len(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).map_or(0, |meta| meta.len())
}

/// The WAL file next to the database file `db`.
fn wal_of(db: &std::path::Path) -> PathBuf {
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    PathBuf::from(wal)
}

/// The checkpointer thread copies committed pages back into the main file
/// while the pool stays open, with no inline checkpoint and nobody else
/// checkpointing. Without it the main file would stay at its first size
/// until the last connection closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpointer_copies_the_wal_back_while_the_pool_is_open() {
    let (dir, db) = setup(
        "ckpt-bg",
        Options {
            checkpoint_pages: 4,
            ..Options::default()
        },
    )
    .await;
    let before = file_len(&dir.db());
    for v in 0..64_i64 {
        db.write(move |tx| {
            tx.execute("INSERT INTO t (v) VALUES (?1)", [v])?;
            tx.execute("CREATE TABLE IF NOT EXISTS blobs (b BLOB NOT NULL)", [])?;
            tx.execute("INSERT INTO blobs (b) VALUES (zeroblob(8192))", [])?;
            Ok::<_, Error>(())
        })
        .await
        .unwrap();
    }
    // 64 × 8 KiB of blobs have been committed; the main file must catch up.
    let want = before + 64 * 8192;
    let deadline = std::time::Instant::now() + PATIENCE;
    while file_len(&dir.db()) < want {
        assert!(
            std::time::Instant::now() < deadline,
            "main file stayed at {} bytes (want ≥ {want}) with the pool open",
            file_len(&dir.db())
        );
        // sleep: polling another thread's checkpoint; no event to wait on.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(values(&db).await, (0..64).collect::<Vec<_>>());
}

/// The WAL stays bounded even when background checkpoints never run: at
/// [`Options::checkpoint_limit_pages`] the writer catches the log up inline,
/// and its next write rewinds the WAL to the start. Here the checkpointer is
/// never kicked (equal thresholds: the inline pass always fires first) and 400
/// one-page writes go through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wal_stays_bounded_when_background_checkpoints_fall_behind() {
    const LIMIT: u32 = 32;
    let (dir, db) = setup(
        "ckpt-limit",
        Options {
            checkpoint_pages: LIMIT,
            checkpoint_limit_pages: LIMIT,
            ..Options::default()
        },
    )
    .await;
    for v in 0..400_i64 {
        db.write(move |tx| {
            tx.execute("CREATE TABLE IF NOT EXISTS blobs (b BLOB NOT NULL)", [])?;
            tx.execute("INSERT INTO blobs (b) VALUES (zeroblob(3000))", [])?;
            tx.execute("INSERT INTO t (v) VALUES (?1)", [v])?;
            Ok::<_, Error>(())
        })
        .await
        .unwrap();
    }
    // WAL header (32 B) + frames of (24 B header + 4 KiB page). One write adds
    // a handful of frames, so allow the limit plus one write's worth.
    let frame = 24 + 4096;
    let bound = 32 + u64::from(LIMIT + 16) * frame;
    let wal = file_len(&wal_of(&dir.db()));
    assert!(wal <= bound, "WAL grew to {wal} bytes, bound {bound}");
    assert_eq!(values(&db).await.len(), 400);
}

/// J632 review, finding 1 (#473): a write closure that fails applies nothing,
/// even when it ran `COMMIT` itself before failing. Today the stray `COMMIT`
/// makes the rows written before it durable, the caller still receives the
/// closure's `Err`, and the module's "commits only if the closure returns
/// `Ok`" guarantee no longer holds. (The existing left-open test writes nothing
/// before its `COMMIT`, so it cannot see this.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closure_that_commits_itself_then_fails_applies_nothing() {
    let (_dir, db) = setup("stray-commit", Options::default()).await;
    let outcome = db
        .write(|tx| {
            tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
            let _ = tx.execute_batch("COMMIT; BEGIN;");
            Err::<(), _>(TestError::Refused)
        })
        .await;
    assert!(matches!(outcome, Err(TestError::Refused)), "{outcome:?}");
    assert_eq!(
        values(&db).await,
        Vec::<i64>::new(),
        "a failed write left its rows behind"
    );
}

/// J632 review, finding 2 (#473): a read closure cannot write, not even after
/// it switches `query_only` off on its own connection. Today the pragma is an
/// ordinary per-connection flag, so the closure writes (taking the write lock
/// next to the one writer), and the reader stays writable for every later
/// read job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_closure_cannot_switch_query_only_off() {
    let (_dir, db) = setup(
        "query-only-off",
        Options {
            readers: 1,
            ..Options::default()
        },
    )
    .await;
    let outcome = db
        .read(|tx| {
            tx.execute_batch("PRAGMA query_only = OFF")?;
            tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
            Ok::<_, Error>(())
        })
        .await;
    assert!(outcome.is_err(), "a read closure wrote: {outcome:?}");
    assert_eq!(values(&db).await, Vec::<i64>::new());
}

/// How many frames the live WAL log of `db` holds right now, measured on a
/// fresh connection of its own.
///
/// `PRAGMA wal_checkpoint(PASSIVE)` reports the log's length in frames. A
/// connection that has not read anything yet has not loaded the WAL index and
/// reports `-1` (J632's probe hit exactly that), so this reads a row first.
fn live_wal_frames(db: &std::path::Path) -> i64 {
    let probe = rusqlite::Connection::open(db).unwrap();
    let _: i64 = probe
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .unwrap();
    let (busy, log, _): (i64, i64, i64) = probe
        .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .unwrap();
    assert_eq!(busy, 0, "probe checkpoint was blocked");
    assert!(log >= 0, "probe did not load the WAL index");
    log
}

/// The documented exception to the WAL bound, and the recovery from it (J632
/// finding 3, #473). While a read transaction stays open, its snapshot pins
/// the WAL: no checkpoint may copy past it and the log cannot rewind, so the
/// WAL grows far past [`Options::checkpoint_limit_pages`]. Once the read ends,
/// the next write's inline pass copies the backlog and the following write
/// rewinds the log. The writer's `journal_size_limit` then truncates the file
/// back under the bound, so the disk space returns while the pool stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wal_shrinks_back_after_a_long_read_ends() {
    const LIMIT: u32 = 32;
    let (dir, db) = setup(
        "ckpt-pinned",
        Options {
            readers: 2,
            // Equal thresholds: inline checkpoints only, so the test does not
            // depend on when the checkpointer thread gets scheduled.
            checkpoint_pages: LIMIT,
            checkpoint_limit_pages: LIMIT,
            ..Options::default()
        },
    )
    .await;
    let write_batch = |db: &Database, from: i64, count: i64| {
        let db = db.clone();
        async move {
            for v in from..from + count {
                db.write(move |tx| {
                    tx.execute("CREATE TABLE IF NOT EXISTS blobs (b BLOB NOT NULL)", [])?;
                    tx.execute("INSERT INTO blobs (b) VALUES (zeroblob(3000))", [])?;
                    tx.execute("INSERT INTO t (v) VALUES (?1)", [v])?;
                    Ok::<_, Error>(())
                })
                .await
                .unwrap();
            }
        }
    };
    let frame = 24 + 4096;
    let bound = 32 + u64::from(LIMIT + 16) * frame;

    // Pin a snapshot on one reader until `release` is sent to.
    let (release, wait) = mpsc::channel::<()>();
    let (started, is_started) = tokio::sync::oneshot::channel::<i64>();
    let pinned_db = db.clone();
    let pinned = tokio::spawn(async move {
        pinned_db
            .read(move |tx| {
                let seen: i64 = tx.query_row("SELECT count(*) FROM t", [], |row| row.get(0))?;
                let _ = started.send(seen);
                // Hold the snapshot until the test sends `release`, however long the 400
                // writes take: with the WAL pinned, each commit tries an inline checkpoint
                // that syncs, and on a host busy writing build output the batch outran a 20 s
                // timeout here, ended the pin early and let the WAL rewind (#963). This is
                // still no hang: a failing test drops `release`, which ends the wait.
                let _ = wait.recv();
                Ok::<_, Error>(seen)
            })
            .await
            .unwrap()
    });
    assert_eq!(
        tokio::time::timeout(PATIENCE, is_started)
            .await
            .unwrap()
            .unwrap(),
        0
    );

    write_batch(&db, 0, 400).await;
    let pinned_len = file_len(&wal_of(&dir.db()));
    assert!(
        pinned_len > 4 * bound,
        "a pinned read should hold the WAL far past the bound: {pinned_len} bytes, bound {bound}"
    );

    release.send(()).unwrap();
    assert_eq!(pinned.await.unwrap(), 0, "the read kept its snapshot");

    // First write: its commit is past the limit, so the writer copies the
    // whole backlog inline. Second: the log rewinds, and that commit
    // truncates the file. One more for slack.
    write_batch(&db, 400, 3).await;
    let after_len = file_len(&wal_of(&dir.db()));
    let frames = live_wal_frames(&dir.db());
    eprintln!(
        "wal: pinned {pinned_len} B, after release {after_len} B, {frames} live frames, bound {bound} B"
    );
    assert!(
        after_len <= bound,
        "WAL file stayed at {after_len} bytes after the read ended, bound {bound}"
    );
    assert!(
        frames <= i64::from(LIMIT + 16),
        "{frames} live frames after the read ended, limit {LIMIT}"
    );
    assert_eq!(values(&db).await.len(), 403);
}

/// Failed checkpoints are logged at most once per window, with a count of the
/// ones held back. BUSY and LOCKED, the expected race between the two
/// checkpoint paths, are never counted (J632 finding 4, #473).
#[test]
fn checkpoint_failures_are_rate_limited() {
    use crate::pool::CheckpointFailures;
    use rusqlite::ffi;
    let failure = |code| rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
    let full = failure(ffi::SQLITE_FULL);
    let start = std::time::Instant::now();
    let mut failures = CheckpointFailures::new("test");
    assert!(!failures.failed(&failure(ffi::SQLITE_BUSY), Some(9), start));
    assert!(!failures.failed(&failure(ffi::SQLITE_LOCKED), Some(9), start));
    assert!(failures.failed(&full, Some(9), start), "first failure logs");
    let soon = start + Duration::from_secs(1);
    assert!(
        !failures.failed(&full, Some(10), soon),
        "held back in the window"
    );
    assert!(
        !failures.failed(&full, None, soon),
        "held back in the window"
    );
    let later = start + Duration::from_secs(61);
    assert!(
        failures.failed(&full, None, later),
        "logs again after the window"
    );
}

/// `close` runs what was already queued, then stops every thread, empties
/// the WAL into the main file, and turns later calls on every clone into
/// [`Error::Closed`] instead of hanging (J632 finding 5, #473).
///
/// A connection from outside the pool stays open across `close` (J681
/// finding 3). Without it, the last pool connection to close would checkpoint
/// and delete the WAL on its own, and the test would pass even with the
/// writer's final TRUNCATE checkpoint removed. With it, only that checkpoint
/// can empty the WAL, which is what a second process (the CLI, or another
/// server during a handover) sees in production.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_finishes_queued_work_checkpoints_and_stops() {
    let (dir, db) = setup("close", Options::default()).await;
    let outside = rusqlite::Connection::open(dir.db()).unwrap();
    // Reading once maps the WAL index, so this connection really shares the
    // log; it holds no transaction afterwards, so it never blocks TRUNCATE.
    let _: i64 = outside
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .unwrap();
    for v in 0..50_i64 {
        db.write(move |tx| {
            tx.execute("INSERT INTO t (v) VALUES (?1)", [v])?;
            Ok::<_, Error>(())
        })
        .await
        .unwrap();
    }
    assert!(
        file_len(&wal_of(&dir.db())) > 0,
        "the writes should be in the WAL"
    );

    // A write queued behind a busy writer still runs when close is called.
    let (release, gate) = gate_writer(&db).await;
    let queued_db = db.clone();
    let queued = tokio::spawn(async move {
        queued_db
            .write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (50)", [])?;
                Ok::<_, Error>(())
            })
            .await
    });
    while db.queued_writes() == 0 {
        // sleep: waiting for the spawned task to enqueue; no event to wait on.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let closing_db = db.clone();
    let closing = tokio::spawn(async move { closing_db.close().await });
    release.send(()).unwrap();
    gate.await.unwrap();
    queued.await.unwrap().unwrap();
    tokio::time::timeout(PATIENCE, closing)
        .await
        .unwrap()
        .unwrap();

    let other = db.clone();
    let write = other.write(|_| Ok::<_, Error>(())).await;
    assert!(matches!(write, Err(Error::Closed)), "{write:?}");
    let read = db.read(|_| Ok::<_, Error>(())).await;
    assert!(matches!(read, Err(Error::Closed)), "{read:?}");
    // A second close has nothing left to do.
    tokio::time::timeout(PATIENCE, db.close()).await.unwrap();

    assert_eq!(
        file_len(&wal_of(&dir.db())),
        0,
        "close left WAL frames behind while another connection was open"
    );
    let count: i64 = outside
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 51);
}

/// A database the pool creates is private from its first byte: the file,
/// its `-wal` and its `-shm` are 0600 under the usual 022 umask (which would
/// otherwise give 0644), the same mode the server's sqlx path sets with
/// `set_private_file` (J632 finding 5, #473).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_created_database_and_its_wal_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let (dir, db) = setup("private", Options::default()).await;
    db.write(|tx| {
        tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
        Ok::<_, Error>(())
    })
    .await
    .unwrap();
    let mut shm = dir.db().into_os_string();
    shm.push("-shm");
    for path in [dir.db(), wal_of(&dir.db()), PathBuf::from(shm)] {
        assert_eq!(mode(&path), 0o600, "{}", path.display());
    }
}
