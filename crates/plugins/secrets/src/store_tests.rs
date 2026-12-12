//! What the node tells a writer when a directory flush fails, tested with
//! injected failures (#609).

use super::*;
use crate::{
    envelope::{VaultKey, seal_vault_envelope},
    stream::VaultWriteStream,
};

/// Records the directories the store flushes and fails the chosen ones.
#[derive(Default)]
pub(super) struct FlushProbe {
    flushed: Vec<PathBuf>,
    failing: Vec<PathBuf>,
}

impl FlushProbe {
    /// Notes a flush of `path`, failing it when the test asked for that.
    pub(super) fn observe(&mut self, path: &Path) -> io::Result<()> {
        if self.failing.iter().any(|failing| failing == path) {
            return Err(io::Error::other("injected flush failure"));
        }
        self.flushed.push(path.to_path_buf());
        Ok(())
    }
}

/// Fixed current timestamp in Unix seconds.
const NOW: i64 = 1_800_000_000;

/// One enabled node whose vault directory does not exist yet.
struct Fixture {
    dir: tempfile::TempDir,
    authority: TransferAuthority,
    store: SecretsNodeStore,
    vault_id: VaultId,
}

impl Fixture {
    /// Creates a node storing under `<temp>/data/vaults`.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let authority = TransferAuthority::from_bytes([0x44u8; 32]);
        let store = SecretsNodeStore::new(
            "node-crash",
            dir.path().join("data").join("vaults"),
            authority.clone(),
        );
        store.set_role_enabled(true);
        Self {
            dir,
            authority,
            store,
            vault_id: VaultId::generate().expect("os random"),
        }
    }

    /// Returns the envelope for generation `generation`.
    fn envelope(&self, generation: u64) -> VaultEnvelope {
        let key = VaultKey::from_bytes([0x45u8; 32]);
        let request = format!("req-{generation}");
        seal_vault_envelope(&self.vault_id, generation, &key, &request, b"payload").expect("seal")
    }

    /// Returns a write grant for the step to `generation`.
    fn grant(&self, generation: u64) -> TransferGrant {
        self.authority
            .issue(
                "node-crash",
                &self.vault_id,
                TransferAction::Write,
                Some(generation - 1),
                "actor",
                &format!("req-{generation}"),
                NOW + 60,
            )
            .expect("grant")
    }

    /// Writes `envelope` as the step to its generation.
    fn put(&self, envelope: &VaultEnvelope) -> Result<WriteReceipt, StorageError> {
        let generation = envelope.generation;
        self.store
            .put_conditional(&self.grant(generation), generation - 1, envelope, NOW)
    }

    /// Makes flushes of `paths` fail from now on.
    fn fail_flushes_of(&self, paths: &[&Path]) {
        let mut probe = self.store.inner.flush_probe.lock().expect("probe");
        probe.failing = paths.iter().map(|path| path.to_path_buf()).collect();
        probe.flushed.clear();
    }

    /// Returns the directories flushed since the failures were last set.
    fn flushed(&self) -> Vec<PathBuf> {
        self.store
            .inner
            .flush_probe
            .lock()
            .expect("probe")
            .flushed
            .clone()
    }

    /// Returns the generation the node stores.
    fn stored_generation(&self) -> u64 {
        self.store
            .read_stored_envelope(&self.vault_id)
            .expect("read")
            .map_or(0, |envelope| envelope.generation)
    }
}

/// A failed flush after the rename reports the new file as stored but not
/// confirmed, and sending the same envelope again confirms it.
#[test]
fn failed_flush_after_rename_reports_stored_but_unconfirmed() {
    let node = Fixture::new();
    let root = node.store.root_dir().to_path_buf();
    node.put(&node.envelope(1)).expect("first write");

    node.fail_flushes_of(&[&root]);
    let second = node.envelope(2);
    let receipt = node.put(&second).expect("the file is in place");
    assert!(!receipt.durable);
    assert_eq!(receipt.generation, 2);
    assert_eq!(node.stored_generation(), 2);

    let retry = node.put(&second).expect("retry");
    assert!(retry.idempotent_retry);
    assert!(!retry.durable);

    node.fail_flushes_of(&[]);
    let confirmed = node.put(&second).expect("retry");
    assert!(confirmed.idempotent_retry && confirmed.durable);
    assert_eq!(node.flushed(), vec![root]);
}

/// The first write flushes the parents of the directories it created; a failed
/// parent flush is reported and retried by the next write.
#[test]
fn first_write_flushes_new_parent_directories_until_it_succeeds() {
    let node = Fixture::new();
    let root = node.store.root_dir().to_path_buf();
    let data = node.dir.path().join("data");
    let base = node.dir.path().to_path_buf();

    node.fail_flushes_of(&[&base]);
    assert!(!node.put(&node.envelope(1)).expect("first write").durable);
    assert_eq!(node.flushed(), vec![root.clone(), data]);

    node.fail_flushes_of(&[]);
    assert!(node.put(&node.envelope(2)).expect("second write").durable);
    assert_eq!(node.flushed(), vec![root.clone(), base]);

    node.fail_flushes_of(&[]);
    assert!(node.put(&node.envelope(3)).expect("third write").durable);
    assert_eq!(node.flushed(), vec![root]);
}

/// A stream commit reports a failed flush the same way.
#[test]
fn failed_flush_after_a_stream_commit_reports_unconfirmed() {
    let node = Fixture::new();
    let bytes = serde_json::to_vec(&node.envelope(1)).expect("serialize");
    let mut stream = VaultWriteStream::open(
        &node.store,
        &node.grant(1),
        &node.vault_id,
        0,
        "req-1",
        bytes.len(),
        NOW,
    )
    .expect("open");
    stream.write_frame(&bytes, NOW).expect("frame");
    node.fail_flushes_of(&[node.store.root_dir()]);
    let receipt = stream.finish(NOW).expect("the file is in place");
    assert!(!receipt.durable);
    assert_eq!(node.stored_generation(), 1);
}

/// A restore counts the vaults it could not confirm, and confirms them when run again.
#[test]
fn restore_counts_unconfirmed_vaults() {
    let node = Fixture::new();
    let bundle = BackupBundle {
        version: 1,
        envelopes: vec![node.envelope(1)],
    };
    node.fail_flushes_of(&[node.store.root_dir()]);
    let report = node
        .store
        .restore_encrypted_backup(&bundle)
        .expect("restore");
    assert_eq!((report.restored_vaults, report.unconfirmed_vaults), (1, 1));
    node.fail_flushes_of(&[]);
    let again = node
        .store
        .restore_encrypted_backup(&bundle)
        .expect("restore");
    assert_eq!((again.unchanged_vaults, again.unconfirmed_vaults), (1, 0));
}

/// A retried stream commit reports an unconfirmed file until a flush succeeds.
#[test]
fn a_retried_stream_commit_reports_unconfirmed_until_flushed() {
    let node = Fixture::new();
    let bytes = serde_json::to_vec(&node.envelope(1)).expect("serialize");
    let stream_commit = || {
        let mut stream = VaultWriteStream::open(
            &node.store,
            &node.grant(1),
            &node.vault_id,
            0,
            "req-1",
            bytes.len(),
            NOW,
        )
        .expect("open");
        stream.write_frame(&bytes, NOW).expect("frame");
        stream.finish(NOW).expect("the file is in place")
    };
    node.fail_flushes_of(&[node.store.root_dir()]);
    assert!(!stream_commit().durable);
    let retry = stream_commit();
    assert!(retry.idempotent_retry && !retry.durable);
    node.fail_flushes_of(&[]);
    let confirmed = stream_commit();
    assert!(confirmed.idempotent_retry && confirmed.durable);
}

/// A deleted vault's id stays used: replaying its first file (with the old key and file a relay kept), streaming it
/// or restoring an old backup of it is refused, also after the node restarts (Neon review of 8ca16b3a4b, P2-4).
#[test]
fn a_deleted_vault_cannot_be_created_again() {
    let node = Fixture::new();
    let first = node.envelope(1);
    node.put(&first).expect("first write");
    node.put(&node.envelope(2)).expect("second write");
    node.store.tombstone_vault(&node.vault_id).expect("delete");
    assert_eq!(node.stored_generation(), 0, "the file is gone");
    assert!(!node.store.envelope_path(&node.vault_id).exists());

    let replayed = node.put(&first);
    assert!(
        matches!(replayed, Err(StorageError::Deleted)),
        "replayed create: {replayed:?}"
    );
    let bytes = serde_json::to_vec(&first).expect("serialize");
    let streamed = VaultWriteStream::open(
        &node.store,
        &node.grant(1),
        &node.vault_id,
        0,
        "req-1",
        bytes.len(),
        NOW,
    )
    .and_then(|mut stream| {
        stream.write_frame(&bytes, NOW)?;
        stream.finish(NOW)
    });
    assert!(
        matches!(streamed, Err(StorageError::Deleted)),
        "streamed create: {streamed:?}"
    );
    let restored = node.store.restore_encrypted_backup(&BackupBundle {
        version: 1,
        envelopes: vec![first.clone()],
    });
    assert!(
        matches!(restored, Err(StorageError::Deleted)),
        "restored backup: {restored:?}"
    );
    let read = node
        .authority
        .issue(
            "node-crash",
            &node.vault_id,
            TransferAction::Read,
            None,
            "actor",
            "req-read",
            NOW + 60,
        )
        .expect("grant");
    assert!(matches!(
        node.store.head(&read, &node.vault_id, NOW),
        Err(StorageError::Deleted)
    ));
    assert!(matches!(
        node.store.get(&read, &node.vault_id, NOW),
        Err(StorageError::Deleted)
    ));

    // The mark is on disk, so a restarted node keeps refusing.
    let restarted = SecretsNodeStore::new(
        "node-crash",
        node.store.root_dir().to_path_buf(),
        node.authority.clone(),
    );
    restarted.set_role_enabled(true);
    let again = restarted.put_conditional(&node.grant(1), 0, &first, NOW);
    assert!(
        matches!(again, Err(StorageError::Deleted)),
        "after restart: {again:?}"
    );
    assert_eq!(restarted.vault_count().expect("count"), 0);
    // Deleting twice is fine, and another vault on the node is untouched.
    node.store
        .tombstone_vault(&node.vault_id)
        .expect("delete again");
    let other = Fixture {
        vault_id: VaultId::generate().expect("os random"),
        ..node
    };
    other.put(&other.envelope(1)).expect("another vault");
}

/// A crash after the tombstone was flushed but before the vault's file was removed leaves both on disk. The tombstone
/// wins: reads, chunk reads, the vault count and a backup export all treat the vault as deleted, so a deleted vault is
/// never handed out or carried into a backup (Neon re-review of f1e59325ee, P3-1).
#[test]
fn a_tombstone_wins_over_a_file_a_crash_left_behind() {
    let node = Fixture::new();
    node.put(&node.envelope(1)).expect("write");
    // What a crash between the two steps of `tombstone_vault` leaves: the mark, and the file still there.
    let mark = node
        .store
        .root_dir()
        .join(format!("{}.deleted", node.vault_id.as_str()));
    fs::write(&mark, b"").expect("tombstone");
    assert!(node.store.envelope_path(&node.vault_id).exists());

    let read = node
        .authority
        .issue(
            "node-crash",
            &node.vault_id,
            TransferAction::Read,
            None,
            "actor",
            "req-read",
            NOW + 60,
        )
        .expect("grant");
    let head = node.store.head(&read, &node.vault_id, NOW);
    assert!(matches!(head, Err(StorageError::Deleted)), "head: {head:?}");
    let get = node.store.get(&read, &node.vault_id, NOW);
    assert!(matches!(get, Err(StorageError::Deleted)), "get: {get:?}");
    let chunk = node
        .store
        .get_chunk_slice(&read, &node.vault_id, 0, 64, NOW);
    assert!(
        matches!(chunk, Err(StorageError::Deleted)),
        "chunk: {chunk:?}"
    );
    assert_eq!(node.store.vault_count().expect("count"), 0);
    let backup = node.store.export_encrypted_backup().expect("export");
    assert!(
        backup.envelopes.is_empty(),
        "a deleted vault left in a backup"
    );
}
