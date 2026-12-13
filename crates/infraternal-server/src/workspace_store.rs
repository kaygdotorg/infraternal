//! Coordinator storage for the current end-to-end encrypted workspace (D418, D424).
//! One transaction checks authority, compares the authenticated client's expected
//! head and commits the new ciphertext. Publication follows successful commits.

// SPDX-License-Identifier: AGPL-3.0-only

use crate::{
    auth::{self, account_events::AccountEvents},
    completion::DetachOnDrop,
};
use infraternal_db::{
    Database,
    rusqlite::{OptionalExtension, Transaction, params},
};
use infraternal_plugin_secrets::workspace::{
    Checkpoint, Envelope, MAX_WORKSPACE_FRAME, SaveResult,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::RwLock;

/// Hosts the store on the existing authenticated control link.
mod socket;
pub(crate) use socket::WorkspacePlugin;

/// New schema owned by this feature. Account retirement currently tombstones users;
/// the trigger and foreign key erase the ciphertext in either type of deletion.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS workspace_heads (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    envelope TEXT NOT NULL CHECK(length(CAST(envelope AS BLOB)) <= 73728)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS erase_workspace_on_account_removal
    AFTER UPDATE OF removed_at ON users
    WHEN NEW.removed_at IS NOT NULL
BEGIN
    DELETE FROM workspace_heads WHERE user_id=NEW.id;
END;";

/// Ciphertext-only database handles and live, account-scoped change hints.
#[derive(Clone)]
struct Store {
    db: Database,
    changes: Arc<AccountEvents>,
    admission: Arc<Admission>,
}

/// A generation fences queued writes across disable and re-enable. The guard
/// lets disable join a write already admitted inside the SQLite transaction.
struct Admission {
    /// Odd generations accept writes. The runtime serializes configuration changes.
    generation: AtomicU64,
    /// Held until every retained write has committed or refused admission.
    writes: RwLock<()>,
}

impl Admission {
    /// Compare with the worker's original enabled generation.
    fn permits(&self, generation: u64) -> bool {
        generation % 2 == 1 && self.generation.load(Ordering::Acquire) == generation
    }
}

impl Store {
    /// Initialize the empty workspace schema before admitting any control frames.
    async fn open(db: Database) -> Result<Self, infraternal_db::Error> {
        db.write(|tx| {
            tx.execute_batch(SCHEMA)
                .map_err(infraternal_db::Error::from)
        })
        .await?;
        Ok(Self {
            db,
            changes: Arc::default(),
            admission: Arc::new(Admission {
                generation: AtomicU64::new(1),
                writes: RwLock::new(()),
            }),
        })
    }

    /// Fence queued writes before the runtime aborts its socket workers.
    fn configure(&self, enabled: bool) {
        if self.generation() % 2 != u64::from(enabled) {
            self.admission.generation.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Capture the current generation before constructing a socket worker.
    fn generation(&self) -> u64 {
        self.admission.generation.load(Ordering::Acquire)
    }

    /// Wait for a save admitted before disable to finish publishing its commit.
    async fn stopped(&self) {
        let _writes = self.admission.writes.write().await;
    }

    /// Authenticate and read the latest account envelope without sliding the session.
    async fn load(
        &self,
        account: String,
        token_hash: String,
    ) -> Result<Option<Envelope>, auth::Error> {
        let now = crate::runtime::unix_seconds().map_err(|_| auth::Error::Denied)?;
        self.db
            .read(move |tx| {
                authorize(tx, &account, &token_hash, now)?;
                let encoded: Option<String> = tx
                    .prepare_cached("SELECT envelope FROM workspace_heads WHERE user_id=?")
                    .and_then(|mut statement| {
                        statement.query_row([account], |row| row.get(0)).optional()
                    })
                    .map_err(infraternal_db::Error::from)?;
                encoded
                    .map(|body| serde_json::from_str(&body).map_err(|_| auth::Error::Invalid))
                    .transpose()
            })
            .await
    }

    /// Persist the ciphertext or return the head that defeated its compare-and-set.
    /// Once an operation enters the writer queue it owns its post-commit notice.
    async fn save(
        &self,
        account: String,
        token_hash: String,
        envelope: Envelope,
        generation: u64,
    ) -> Result<SaveResult, auth::Error> {
        let next = envelope.checkpoint().map_err(|_| auth::Error::Invalid)?;
        let parent = envelope.parent();
        let body = serde_json::to_string(&envelope).map_err(|_| auth::Error::Invalid)?;
        if body.len() > MAX_WORKSPACE_FRAME {
            return Err(auth::Error::Invalid);
        }
        let db = self.db.clone();
        let notifications = Arc::clone(&self.changes);
        let admission = Arc::clone(&self.admission);
        let now = crate::runtime::unix_seconds().map_err(|_| auth::Error::Denied)?;
        DetachOnDrop::new(Box::pin(async move {
            let _write = admission.writes.read().await;
            if !admission.permits(generation) {
                return Err(auth::Error::Denied);
            }
            let user = account.clone();
            let transaction_admission = admission.clone();
            let (result, changed) = db
                .write(move |tx| {
                    if !transaction_admission.permits(generation) {
                        return Err(auth::Error::Denied);
                    }
                    authorize(tx, &user, &token_hash, now)?;
                    compare_and_set(tx, &user, next, parent, &body)
                })
                .await?;
            if changed {
                #[cfg(test)]
                commit_probe::record(&account);
                notifications.publish(&account, None);
            }
            Ok(result)
        }))
        .on_runtime(tokio::runtime::Handle::current())
        .await
    }
}

/// Fixture-only timestamps at the writer receipt, before reply or publication.
#[cfg(test)]
pub(crate) mod commit_probe {
    use std::{sync::Mutex, time::Instant};
    use tokio::sync::watch;

    /// Account-scoped probe slot. The measuring socket test is serialized.
    static ACTIVE: Mutex<Option<(String, watch::Sender<Option<Instant>>)>> = Mutex::new(None);

    /// Owns the probe for the lifetime of one measurement.
    // Only the workspace socket test measures, and it needs the mesh too.
    #[cfg_attr(not(feature = "mesh"), allow(dead_code))]
    pub(crate) struct Probe;

    impl Drop for Probe {
        fn drop(&mut self) {
            *ACTIVE.lock().unwrap() = None;
        }
    }

    /// Begin recording commit timestamps for this fixture account.
    // Only the workspace socket test measures, and it needs the mesh too.
    #[cfg_attr(not(feature = "mesh"), allow(dead_code))]
    pub(crate) fn start(account: &str) -> (Probe, watch::Receiver<Option<Instant>>) {
        let (sender, receiver) = watch::channel(None);
        assert!(
            ACTIVE
                .lock()
                .unwrap()
                .replace((account.to_owned(), sender))
                .is_none()
        );
        (Probe, receiver)
    }

    /// Report just the time, before the workspace subscriber is signaled.
    pub(super) fn record(account: &str) {
        if let Some((requested, sender)) = ACTIVE.lock().unwrap().as_ref()
            && requested == account
        {
            sender.send_replace(Some(Instant::now()));
        }
    }
}

/// Use the exact live session and exclude tombstoned accounts inside the transaction.
fn authorize(tx: &Transaction<'_>, user: &str, hash: &str, now: i64) -> Result<(), auth::Error> {
    auth::require_live_session_rusqlite(tx, hash, user, now)?;
    let active: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND removed_at IS NULL)",
            [user],
            |row| row.get(0),
        )
        .map_err(infraternal_db::Error::from)?;
    if !active {
        return Err(auth::Error::Denied);
    }
    Ok(())
}

/// Read just the small head identity during a write. The D379 writer serializes
/// concurrent compare-and-set requests, including a first insert.
fn compare_and_set(
    tx: &Transaction<'_>,
    user: &str,
    next: Checkpoint,
    expected: Option<Checkpoint>,
    body: &str,
) -> Result<(SaveResult, bool), auth::Error> {
    let head = tx
        .prepare_cached("SELECT revision,digest FROM workspace_heads WHERE user_id=?")
        .and_then(|mut statement| {
            statement
                .query_row([user], |row| {
                    let revision: i64 = row.get(0)?;
                    let revision = u64::try_from(revision).map_err(|_| {
                        infraternal_db::rusqlite::Error::IntegralValueOutOfRange(0, revision)
                    })?;
                    Ok(Checkpoint {
                        revision,
                        digest: row.get(1)?,
                    })
                })
                .optional()
        })
        .map_err(infraternal_db::Error::from)?;
    if head == Some(next) {
        return Ok((SaveResult::Saved { checkpoint: next }, false));
    }
    if head != expected {
        return Ok((SaveResult::Conflict { head }, false));
    }

    let revision = i64::try_from(next.revision).map_err(|_| auth::Error::Invalid)?;
    tx.prepare_cached(
        "INSERT INTO workspace_heads(user_id,revision,digest,envelope) VALUES(?,?,?,?)
         ON CONFLICT(user_id) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,envelope=excluded.envelope"
    ).and_then(|mut statement| statement.execute(params![user, revision, next.digest.as_slice(), body]))
        .map_err(infraternal_db::Error::from)?;
    Ok((SaveResult::Saved { checkpoint: next }, true))
}

/// Exercise transaction ordering, post-commit wakes and both account deletions.
#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use infraternal_plugin_secrets::{unlock::AccountDek, workspace::WorkspaceKey};

    /// Verify one account's concurrent writes cannot affect another account.
    #[tokio::test]
    async fn workspace_store_cas_replay_scope_and_removal() {
        let path = std::env::temp_dir().join(format!("workspace-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open(&path, infraternal_db::Options::default())
            .await
            .unwrap();
        db.write(|tx| tx.execute_batch(
            "CREATE TABLE users(id TEXT PRIMARY KEY, removed_at INTEGER);
             CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, user_id TEXT, unlocked INTEGER, expires INTEGER, address TEXT);
             INSERT INTO users VALUES('a',NULL),('b',NULL);
             INSERT INTO sessions VALUES('ta','a',1,unixepoch()+600,NULL),('tb','b',1,unixepoch()+600,NULL);"
        ).map_err(infraternal_db::Error::from)).await.unwrap();
        let store = Store::open(db.clone()).await.unwrap();
        let generation = store.generation();
        let mut a = store.changes.subscribe("a");
        let b = store.changes.subscribe("b");
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("a", &dek).unwrap();
        let one = key.seal(None, b"one").unwrap();
        let two = key.seal(None, b"two").unwrap();
        let (r1, r2) = tokio::join!(
            store.save("a".into(), "ta".into(), one.clone(), generation),
            store.save("a".into(), "ta".into(), two.clone(), generation)
        );
        let (won, checkpoint, lost) = match (r1.unwrap(), r2.unwrap()) {
            (SaveResult::Saved { checkpoint }, SaveResult::Conflict { head }) => {
                (one, checkpoint, head)
            }
            (SaveResult::Conflict { head }, SaveResult::Saved { checkpoint }) => {
                (two, checkpoint, head)
            }
            other => panic!("expected one commit: {other:?}"),
        };
        assert_eq!(lost, Some(checkpoint));
        a.changed().await.unwrap();
        assert!(!b.has_changed().unwrap());
        assert!(
            store
                .load("a".into(), "ta".into())
                .await
                .unwrap()
                .is_some_and(|loaded| loaded == won)
        );
        assert!(store.load("b".into(), "tb".into()).await.unwrap().is_none());
        assert!(store.load("a".into(), "tb".into()).await.is_err());
        assert!(
            store
                .save("a".into(), "tb".into(), won.clone(), generation)
                .await
                .is_err()
        );
        assert_eq!(
            store
                .save("a".into(), "ta".into(), won.clone(), generation)
                .await
                .unwrap(),
            SaveResult::Saved { checkpoint }
        );
        assert!(!a.has_changed().unwrap());

        let successor = key.seal(Some(checkpoint), b"successor").unwrap();
        store
            .save("a".into(), "ta".into(), successor.clone(), generation)
            .await
            .unwrap();
        assert_eq!(
            store
                .save("a".into(), "ta".into(), won, generation)
                .await
                .unwrap(),
            SaveResult::Conflict {
                head: Some(successor.checkpoint().unwrap())
            }
        );
        a.changed().await.unwrap();
        let (started, waiting) = tokio::sync::oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel();
        let busy_database = db.clone();
        let busy = tokio::spawn(async move {
            busy_database
                .write(move |_| {
                    started.send(()).unwrap();
                    blocker.recv().unwrap();
                    Ok::<_, infraternal_db::Error>(())
                })
                .await
                .unwrap();
        });
        waiting.await.unwrap();
        let queued = key
            .seal(Some(successor.checkpoint().unwrap()), b"disable")
            .unwrap();
        let mut save = Box::pin(store.save("a".into(), "ta".into(), queued, generation));
        assert!(save.as_mut().now_or_never().is_none());
        store.configure(false);
        drop(save);
        release.send(()).unwrap();
        busy.await.unwrap();
        store.stopped().await;
        assert!(!a.has_changed().unwrap());
        assert!(
            store
                .load("a".into(), "ta".into())
                .await
                .unwrap()
                .is_some_and(|loaded| loaded == successor)
        );
        store.configure(true);
        let generation = store.generation();

        let b_key = WorkspaceKey::new("b", &dek).unwrap();
        store
            .save(
                "b".into(),
                "tb".into(),
                b_key.seal(None, b"independent").unwrap(),
                generation,
            )
            .await
            .unwrap();
        db.write(|tx| {
            tx.execute_batch(
            "UPDATE users SET removed_at=unixepoch() WHERE id='a'; DELETE FROM users WHERE id='b';"
        ).map_err(infraternal_db::Error::from)
        })
        .await
        .unwrap();
        let remaining: i64 = db
            .read(|tx| {
                tx.query_row("SELECT count(*) FROM workspace_heads", [], |row| row.get(0))
                    .map_err(infraternal_db::Error::from)
            })
            .await
            .unwrap();
        assert_eq!(remaining, 0);
        assert!(store.load("a".into(), "ta".into()).await.is_err());
        assert!(
            store
                .save(
                    "a".into(),
                    "ta".into(),
                    key.seal(None, b"no").unwrap(),
                    generation
                )
                .await
                .is_err()
        );
        db.write(|tx| tx.execute_batch(
            "INSERT INTO users VALUES('c',NULL);
             INSERT INTO sessions VALUES('expired','c',1,unixepoch()-1,NULL),('revoked','c',1,unixepoch()+600,NULL);
             DELETE FROM sessions WHERE token_hash='revoked';",
        ).map_err(infraternal_db::Error::from)).await.unwrap();
        let key = WorkspaceKey::new("c", &dek).unwrap();
        for credential in ["expired", "revoked"] {
            assert!(store.load("c".into(), credential.into()).await.is_err());
            assert!(
                store
                    .save(
                        "c".into(),
                        credential.into(),
                        key.seal(None, b"no").unwrap(),
                        generation
                    )
                    .await
                    .is_err()
            );
        }
        db.close().await;
        std::fs::remove_file(path).unwrap();
    }
}
