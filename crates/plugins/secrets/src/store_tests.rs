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
        Self::limited(StorageLimits::default())
    }

    /// Like [`Self::new`], with the store's storage limits set to `limits`.
    fn limited(limits: StorageLimits) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let authority = TransferAuthority::from_bytes([0x44u8; 32]);
        let store = SecretsNodeStore::with_limits(
            "node-crash",
            dir.path().join("data").join("vaults"),
            authority.clone(),
            limits,
        );
        store.set_role_enabled(true);
        Self {
            dir,
            authority,
            store,
            vault_id: VaultId::generate().expect("os random"),
        }
    }

    /// Creates another vault, `vault_id`, at generation 1 with a grant-only write.
    fn create_other(&self, vault_id: &VaultId) -> Result<WriteReceipt, StorageError> {
        let key = VaultKey::from_bytes([0x46u8; 32]);
        let envelope = seal_vault_envelope(vault_id, 1, &key, "req-1", b"other").expect("seal");
        let grant = self
            .authority
            .issue(
                "node-crash",
                vault_id,
                TransferAction::Write,
                Some(0),
                "actor",
                "req-1",
                NOW + 60,
            )
            .expect("grant");
        self.store.put_conditional(&grant, 0, &envelope, NOW)
    }

    /// True when none of the fixture vault's files (envelope, write key, wrap) exists.
    fn no_vault_files(&self) -> bool {
        [
            self.store.envelope_path(&self.vault_id),
            self.store.write_key_path(&self.vault_id),
            self.store.wrap_path(&self.vault_id),
        ]
        .iter()
        .all(|path| !path.exists())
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

/// A stream commit reports a failed flush the same way. Streams never create
/// a vault (#830), so the vault exists before the stream writes generation 2.
#[test]
fn failed_flush_after_a_stream_commit_reports_unconfirmed() {
    let node = Fixture::new();
    node.put(&node.envelope(1)).expect("first write");
    let bytes = serde_json::to_vec(&node.envelope(2)).expect("serialize");
    let mut stream = VaultWriteStream::open(
        &node.store,
        &node.grant(2),
        &node.vault_id,
        1,
        "req-2",
        bytes.len(),
        NOW,
    )
    .expect("open");
    stream.write_frame(&bytes, NOW).expect("frame");
    node.fail_flushes_of(&[node.store.root_dir()]);
    let receipt = stream.finish(NOW).expect("the file is in place");
    assert!(!receipt.durable);
    assert_eq!(node.stored_generation(), 2);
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
/// The vault exists first, since streams never create one (#830).
#[test]
fn a_retried_stream_commit_reports_unconfirmed_until_flushed() {
    let node = Fixture::new();
    node.put(&node.envelope(1)).expect("first write");
    let bytes = serde_json::to_vec(&node.envelope(2)).expect("serialize");
    let stream_commit = || {
        let mut stream = VaultWriteStream::open(
            &node.store,
            &node.grant(2),
            &node.vault_id,
            1,
            "req-2",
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

/// The admission a store-level create comes from: a fresh test key source that pins one account's create key, with
/// the source's genesis. What the plugin hands the store for an admitted create (#830).
fn test_origin() -> crate::create_keys::CreateOrigin {
    use crate::test_support::TestCreateKeys;
    let keys = std::sync::Arc::new(TestCreateKeys::default());
    let account = [0x61u8; 16];
    let signer = crate::create_statement::CreateSigningKey::derive(
        &crate::unlock::AccountDek::from_bytes([0x62u8; 32]),
        &account,
    );
    let public = signer.public();
    assert!(keys.pin(account, &public), "pin the create key");
    crate::create_keys::CreateOrigin::for_tests(
        account,
        public.sha256(),
        TestCreateKeys::GENESIS,
        keys,
    )
}

/// A proven create of the fixture's vault at generation 1: write key, a wrap of the real shape, and the chained proof the
/// host has checked by the time it commits, from an admission ([`test_origin`]).
fn proven_create(node: &Fixture) -> Result<WriteReceipt, StorageError> {
    let (envelope, proof) = signed_create(node)?;
    node.store
        .put_proven(&node.grant(1), 0, &envelope, &proof, NOW)
}

/// The envelope and checked proof of [`proven_create`], before either reaches the store.
fn signed_create(node: &Fixture) -> Result<(VaultEnvelope, ProvenWrite), StorageError> {
    let envelope = node.envelope(1);
    let wrap = serde_json::to_string(&crate::unlock::VaultKeyWrap {
        version: 1,
        vault_id: node.vault_id.clone(),
        account_key_binding: envelope.account_key_binding.clone(),
        salt: base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [1u8; 32]),
        nonce: base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [2u8; 12]),
        ciphertext: base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [3u8; 48],
        ),
    })
    .expect("encode wrap");
    let vault_key = VaultKey::from_bytes([0x45u8; 32]);
    let proof = crate::test_support::sign_owner_upload(&vault_key, &envelope, 0, Some(&wrap))
        .expect("sign")
        .proven_create(&vault_key, test_origin())?;
    Ok((envelope, proof))
}

/// A create without a wrap is refused, and no vault, key or wrap reaches the
/// disk. The key rules return the key and wrap as one value, so a create can
/// only store a key together with its wrap. Before that, the write took
/// `proof.wrap.as_deref().unwrap_or("")` and would have stored an empty wrap
/// had the separate wrap check in `check_write_key` ever let one through.
#[test]
fn a_create_without_a_wrap_is_refused() {
    let node = Fixture::new();
    let (envelope, mut proof) = signed_create(&node).expect("signed create");
    let created = check_write_key(&envelope, Some(&proof), None, (None, None)).expect("create");
    assert!(created.is_some_and(|new| new.key == proof.key && !new.wrap.is_empty()));

    proof.wrap = None;
    assert!(matches!(
        check_write_key(&envelope, Some(&proof), None, (None, None)),
        Err(StorageError::ProofRefused)
    ));

    let refused = node
        .store
        .put_proven(&node.grant(1), 0, &envelope, &proof, NOW);
    assert!(
        matches!(refused, Err(StorageError::ProofRefused)),
        "create without a wrap: {refused:?}"
    );
    assert!(!node.store.envelope_path(&node.vault_id).exists());
    assert!(!node.store.wrap_path(&node.vault_id).exists());
}

/// The store's own key backstop: a later write whose proof verifies under a
/// key other than the stored one is refused by `check_write_key`, whatever
/// the action layer let through before it. The same proof against its own key
/// passes, so the refusal is the key and nothing else (Opus re-check of
/// jsec-node-host-core-r2, #830).
#[test]
fn a_later_write_under_another_key_is_refused() {
    let node = Fixture::new();
    let current = node.envelope(1);
    let next = node.envelope(2);
    let stored_key = VaultKey::from_bytes([0x45u8; 32]);
    let other_key = VaultKey::from_bytes([0x46u8; 32]);
    let public =
        |key: &VaultKey| crate::write_proof::WriteSigningKey::derive(key, &node.vault_id).public();
    let proof = crate::test_support::sign_owner_upload(&other_key, &next, 1, None)
        .expect("sign")
        .proven(&other_key, 1)
        .expect("proven");
    assert!(matches!(
        check_write_key(
            &next,
            Some(&proof),
            Some(&current),
            (Some(public(&stored_key)), None)
        ),
        Err(StorageError::ProofRefused)
    ));
    assert!(matches!(
        check_write_key(
            &next,
            Some(&proof),
            Some(&current),
            (Some(public(&other_key)), None)
        ),
        Ok(None)
    ));
}

/// A proven create flushes the vault directory after publishing the write key and wrap and before the envelope's
/// rename, so a power loss never leaves a vault on disk without its write key. When that flush fails, the create
/// fails and no vault exists (Neon review of jsec-node-host, P2-1).
#[test]
fn a_proven_create_flushes_its_key_and_wrap_before_the_vault_appears() {
    let node = Fixture::new();
    let root = node.store.root_dir().to_path_buf();
    // The directory exists and its parents are flushed, so only the vault directory's own flushes remain.
    node.store.ensure_vault_dir().expect("dir");
    assert!(node.store.flush_vault_dirs());

    node.fail_flushes_of(&[&root]);
    let refused = proven_create(&node);
    assert!(
        matches!(refused, Err(StorageError::Io(_))),
        "create with an unflushed key: {refused:?}"
    );
    assert!(
        !node.store.envelope_path(&node.vault_id).exists(),
        "the vault appeared before its key was on disk"
    );

    node.fail_flushes_of(&[]);
    let receipt = proven_create(&node).expect("create");
    assert!(receipt.durable);
    // Once for the key and wrap, once for the envelope.
    assert_eq!(node.flushed(), vec![root.clone(), root]);
}

/// Bytes this process has read through `read` calls so far (`rchar` in
/// `/proc/self/io`).
#[cfg(target_os = "linux")]
fn read_so_far() -> u64 {
    let io = std::fs::read_to_string("/proc/self/io").expect("proc io");
    io.lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .and_then(|value| value.trim().parse().ok())
        .expect("rchar")
}

/// A damaged or planted oversized `<id>.env.json` is refused after reading
/// at most one byte past the largest envelope, on every path that reads a
/// stored envelope: the owner snapshot (head and list), the write paths'
/// `read_stored_envelope`, and the backup export (Neon re-review P2-a).
#[cfg(target_os = "linux")]
#[test]
fn an_oversized_envelope_is_refused_after_a_bounded_read() {
    const HUGE: u64 = 256 << 20;
    let node = Fixture::new();
    node.put(&node.envelope(1)).expect("write");
    // Sparse: no disk is used, but a plain read returns every byte.
    OpenOptions::new()
        .write(true)
        .open(node.store.envelope_path(&node.vault_id))
        .expect("envelope")
        .set_len(HUGE)
        .expect("grow");
    let bounded = |what: &str, refused: bool, before: u64| {
        let read = read_so_far() - before;
        assert!(refused, "{what}: an oversized envelope was accepted");
        assert!(
            read < HUGE / 4,
            "{what}: read {read} bytes of a {HUGE}-byte envelope"
        );
    };
    let before = read_so_far();
    let refused = node.store.snapshot(&node.vault_id).is_err();
    bounded("snapshot", refused, before);
    let before = read_so_far();
    let refused = node.store.read_stored_envelope(&node.vault_id).is_err();
    bounded("read_stored_envelope", refused, before);
    let before = read_so_far();
    let refused = node.store.export_encrypted_backup().is_err();
    bounded("backup export", refused, before);
}

/// Runs `read` on its own thread and requires it to answer "refused" within
/// a generous deadlock guard (not a speed claim). If it blocks, a writer
/// opens the FIFO at `fifo` so the reader sees end of file and the test
/// process can end.
fn refused_without_blocking(what: &str, fifo: &Path, read: impl FnOnce() -> bool + Send + 'static) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(read());
    });
    let Ok(refused) = finished.recv_timeout(std::time::Duration::from_secs(30)) else {
        let _ = OpenOptions::new()
            .write(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(fifo);
        panic!("{what}: reading the envelope blocked on a FIFO");
    };
    assert!(refused, "{what}: a FIFO was read as an envelope");
}

/// A FIFO in place of `<id>.env.json` is refused without blocking on every
/// envelope read, the read stream's open included; a blocked read under
/// `write_lock` would wedge the whole store (Neon re-review P2-a).
#[test]
fn a_fifo_envelope_is_refused_without_blocking() {
    let node = Fixture::new();
    node.put(&node.envelope(1)).expect("write");
    let path = node.store.envelope_path(&node.vault_id);
    fs::remove_file(&path).expect("remove envelope");
    nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("fifo");
    let (store, id) = (node.store.clone(), node.vault_id.clone());
    refused_without_blocking("snapshot", &path, move || store.snapshot(&id).is_err());
    let (store, id) = (node.store.clone(), node.vault_id.clone());
    refused_without_blocking("read_stored_envelope", &path, move || {
        store.read_stored_envelope(&id).is_err()
    });
    let store = node.store.clone();
    refused_without_blocking("backup export", &path, move || {
        store.export_encrypted_backup().is_err()
    });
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
        .expect("read grant");
    let (store, id, grant) = (node.store.clone(), node.vault_id.clone(), read.clone());
    refused_without_blocking("chunk read", &path, move || {
        store.get_chunk_slice(&grant, &id, 0, 4096, NOW).is_err()
    });
    let (store, id) = (node.store.clone(), node.vault_id.clone());
    refused_without_blocking("read stream open", &path, move || {
        store.open_verified_snapshot(&read, &id, NOW).is_err()
    });
}

/// A vault folder that group or others may enter, or a link in its place, is
/// refused and left as it is: no vault is written into it or through the
/// link, and it is never chmod-ed into shape (Neon re-review of
/// jsec-node-host, P3-b).
#[test]
fn a_wide_or_linked_vault_folder_is_refused_not_repaired() {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let node = Fixture::new();
    let root = node.dir.path().join("data").join("vaults");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&root)
        .expect("folder");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(
        node.put(&node.envelope(1)).is_err(),
        "wrote into a wide folder"
    );
    let mode = fs::metadata(&root).expect("folder").permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "the folder was repaired");
    assert!(
        !node.store.envelope_path(&node.vault_id).exists(),
        "a vault was written"
    );

    let linked = Fixture::new();
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let parent = linked.dir.path().join("data");
    fs::create_dir(&parent).expect("parent");
    std::os::unix::fs::symlink(elsewhere.path(), parent.join("vaults")).expect("link");
    assert!(
        linked.put(&linked.envelope(1)).is_err(),
        "wrote through a linked folder"
    );
    assert_eq!(
        fs::read_dir(elsewhere.path()).expect("elsewhere").count(),
        0,
        "a file went through the link"
    );
}

/// Whether `result` is the generic storage-limit refusal.
fn is_storage_full<T>(result: &Result<T, StorageError>) -> bool {
    matches!(result, Err(StorageError::Io(err)) if err.to_string() == "secrets storage limit reached")
}

/// Limits of `vaults` vaults and the default byte budget.
fn vault_cap(vaults: usize) -> StorageLimits {
    StorageLimits {
        vaults,
        ..StorageLimits::default()
    }
}

/// The create one past the vault cap is refused before any of its files is
/// written: no envelope, no `.wkey`, no `.wrap` (#830, review P2-1). Before the
/// cap a host stored every create it was sent.
#[test]
fn the_create_past_the_vault_cap_is_refused_and_leaves_no_files() {
    let node = Fixture::limited(vault_cap(1));
    node.create_other(&VaultId::generate().expect("id"))
        .expect("first vault fits");
    let refused = proven_create(&node);
    assert!(
        is_storage_full(&refused),
        "create past the cap: {refused:?}"
    );
    assert!(node.no_vault_files(), "a refused create left a file");
}

/// At the vault cap, writes to a vault that already exists still go through:
/// the cap counts vaults, and a later generation adds none.
#[test]
fn a_write_to_an_existing_vault_works_at_the_vault_cap() {
    let node = Fixture::limited(vault_cap(1));
    node.put(&node.envelope(1)).expect("create");
    node.put(&node.envelope(2)).expect("write at the cap");
    node.put(&node.envelope(3))
        .expect("another write at the cap");
    assert_eq!(node.stored_generation(), 3);
}

/// Deleting a vault frees its place under the vault cap.
#[test]
fn a_delete_frees_room_under_the_vault_cap() {
    let node = Fixture::limited(vault_cap(1));
    let other = VaultId::generate().expect("id");
    node.create_other(&other).expect("first vault");
    assert!(is_storage_full(&proven_create(&node)));
    node.store.tombstone_vault(&other).expect("delete");
    proven_create(&node).expect("room after the delete");
}

/// Bytes a [`proven_create`] stores: its envelope, `.wkey` and `.wrap`,
/// measured on an unlimited store.
fn proven_create_size() -> u64 {
    let measure = Fixture::new();
    proven_create(&measure).expect("create");
    [
        measure.store.envelope_path(&measure.vault_id),
        measure.store.write_key_path(&measure.vault_id),
        measure.store.wrap_path(&measure.vault_id),
    ]
    .iter()
    .map(|path| fs::metadata(path).expect("stored file").len())
    .sum()
}

/// The byte cap counts a vault's envelope, `.wkey` and `.wrap` together: a
/// create that needs one byte more than the cap allows is refused and leaves
/// no files, and the same create with exactly its size allowed is stored.
#[test]
fn the_byte_cap_counts_envelope_key_and_wrap() {
    let size = proven_create_size();
    let byte_cap = |bytes| StorageLimits {
        bytes,
        ..StorageLimits::default()
    };
    let tight = Fixture::limited(byte_cap(size - 1));
    let refused = proven_create(&tight);
    assert!(
        is_storage_full(&refused),
        "create over the byte cap: {refused:?}"
    );
    assert!(tight.no_vault_files(), "a refused create left a file");

    let exact = Fixture::limited(byte_cap(size));
    proven_create(&exact).expect("create of exactly the cap");
}

/// A stream commit never creates a vault (`create_by_stream`, #830,
/// contracts/secrets-create.md section 7), even with room under every cap:
/// it is refused as `ProofRefused`, leaves no file and no staged file, and a
/// grant write of the same vault still succeeds afterwards, so the refusal
/// was the create itself and not a limit.
#[test]
fn a_stream_never_creates_a_vault() {
    let node = Fixture::new();
    let envelope = node.envelope(1);
    let bytes = serde_json::to_vec(&envelope).expect("serialize");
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
        matches!(streamed, Err(StorageError::ProofRefused)),
        "stream create: {streamed:?}"
    );
    assert!(node.no_vault_files());
    let leftover_tmp = fs::read_dir(node.store.root_dir())
        .expect("list")
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"));
    assert!(!leftover_tmp, "the refused stream left its staged file");
    node.put(&envelope).expect("a grant create still has room");
    assert_eq!(node.stored_generation(), 1);
}

/// A stream commit never creates a vault (`create_by_stream`, #830), and a
/// backup restore that would pass the vault cap is refused: neither leaves
/// the vault's file behind.
#[test]
fn stream_and_restore_creates_respect_the_vault_cap() {
    let node = Fixture::limited(vault_cap(1));
    node.create_other(&VaultId::generate().expect("id"))
        .expect("first vault");

    let envelope = node.envelope(1);
    let bytes = serde_json::to_vec(&envelope).expect("serialize");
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
        matches!(streamed, Err(StorageError::ProofRefused)),
        "stream create: {streamed:?}"
    );
    assert!(node.no_vault_files());

    let restored = node.store.restore_encrypted_backup(&BackupBundle {
        version: 1,
        envelopes: vec![envelope],
    });
    assert!(
        is_storage_full(&restored),
        "restore past the cap: {restored:?}"
    );
    assert!(node.no_vault_files());
}

/// A `.wkey` and `.wrap` with no envelope beside them, which a create leaves
/// when its envelope write or folder flush fails, count toward the byte cap,
/// and the sweep at role enable removes them. Before, the cap counted side
/// files only beside a live envelope, so each failed create left about 4.7 KB
/// the cap never saw (#830, review P3-3).
#[test]
fn orphan_side_files_count_toward_the_byte_cap_until_swept() {
    let size = proven_create_size();
    let node = Fixture::limited(StorageLimits {
        bytes: size + 100,
        ..StorageLimits::default()
    });
    node.store.ensure_vault_dir().expect("dir");
    let orphan = VaultId::generate().expect("id");
    let orphan_files = [
        node.store.write_key_path(&orphan),
        node.store.wrap_path(&orphan),
    ];
    for path in &orphan_files {
        fs::write(path, vec![0u8; 100]).expect("orphan side file");
    }

    let refused = proven_create(&node);
    assert!(
        is_storage_full(&refused),
        "orphans not counted: {refused:?}"
    );
    assert!(node.no_vault_files());

    // The sweep runs when the role is switched on.
    node.store.set_role_enabled(true);
    assert!(
        orphan_files.iter().all(|path| !path.exists()),
        "the sweep kept an orphan side file"
    );
    proven_create(&node).expect("create after the sweep");
}

/// The sweep at role enable removes only side files with no envelope: a live
/// proven vault beside the orphans keeps its `.wkey` and `.wrap`, and its
/// write key still reads back. This pins the envelope check in the sweep;
/// without it the sweep would strip every vault's key and wrap.
#[test]
fn the_sweep_keeps_a_live_vault_side_files() {
    let node = Fixture::new();
    proven_create(&node).expect("create");
    let key = node
        .store
        .write_key(&node.vault_id)
        .expect("read key")
        .expect("stored key");
    let orphan = VaultId::generate().expect("id");
    for path in [
        node.store.write_key_path(&orphan),
        node.store.wrap_path(&orphan),
    ] {
        fs::write(path, b"orphan").expect("orphan side file");
    }

    node.store.set_role_enabled(true);
    assert!(!node.store.write_key_path(&orphan).exists());
    assert!(!node.store.wrap_path(&orphan).exists());
    assert!(node.store.write_key_path(&node.vault_id).exists());
    assert!(node.store.wrap_path(&node.vault_id).exists());
    assert!(
        node.store.write_key(&node.vault_id).expect("read key") == Some(key),
        "the live vault's write key changed"
    );
}

/// Leaves the fixture vault as a proven create that never landed: its `.wrap`
/// and `.wkey` are published (a real 1,984-byte composite key), then the folder
/// flush before the envelope fails, so no envelope exists. Returns the key the
/// orphan files hold.
fn interrupted_create(node: &Fixture) -> Vec<u8> {
    let root = node.store.root_dir().to_path_buf();
    node.store.ensure_vault_dir().expect("dir");
    assert!(node.store.flush_vault_dirs());
    node.fail_flushes_of(&[&root]);
    let refused = proven_create(node);
    assert!(
        matches!(refused, Err(StorageError::Io(_))),
        "interrupted create: {refused:?}"
    );
    node.fail_flushes_of(&[]);
    assert!(!node.store.envelope_path(&node.vault_id).exists());
    assert!(node.store.wrap_path(&node.vault_id).exists());
    let key = fs::read(node.store.write_key_path(&node.vault_id)).expect("orphan key");
    assert_eq!(key.len(), infraternal_sig::PUBLIC_KEY_BYTES);
    key
}

/// After a write without a proof was refused beside the orphan: no vault
/// exists, the orphan files are untouched, and the interrupted create sent
/// again lands with its own key and wrap. The vault is proven only by that
/// create, never by the grant-only write.
fn assert_orphan_kept_and_create_resumes(node: &Fixture, orphan_key: &[u8]) {
    assert!(
        !node.store.envelope_path(&node.vault_id).exists(),
        "a write without a proof created a vault beside an orphan key"
    );
    assert_eq!(
        fs::read(node.store.write_key_path(&node.vault_id)).expect("orphan key"),
        orphan_key
    );
    proven_create(node).expect("the interrupted create sent again");
    assert_eq!(node.stored_generation(), 1);
    assert!(node.store.wrap_path(&node.vault_id).exists());
    assert_eq!(
        fs::read(node.store.write_key_path(&node.vault_id)).expect("create's key"),
        orphan_key
    );
    assert!(
        node.store
            .write_key(&node.vault_id)
            .expect("read key")
            .is_some()
    );
}

/// A grant-only create beside an interrupted proven create's `.wkey`/`.wrap`
/// is refused and writes nothing. Before, it published its envelope next to
/// the orphan, and the vault then counted as proven under the interrupted
/// create's key (#830, port of the JU5F fix).
#[test]
fn a_grant_only_create_beside_an_orphan_key_is_refused() {
    let node = Fixture::new();
    let orphan_key = interrupted_create(&node);
    let refused = node.put(&node.envelope(1));
    assert!(
        matches!(refused, Err(StorageError::ProofRefused)),
        "grant-only create beside an orphan: {refused:?}"
    );
    assert_orphan_kept_and_create_resumes(&node, &orphan_key);
}

/// A stream commit that would create the vault beside an orphan key is
/// refused the same way, and its staged file is removed.
#[test]
fn a_streamed_create_beside_an_orphan_key_is_refused() {
    let node = Fixture::new();
    let orphan_key = interrupted_create(&node);
    let bytes = serde_json::to_vec(&node.envelope(1)).expect("serialize");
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
        matches!(streamed, Err(StorageError::ProofRefused)),
        "stream beside an orphan: {streamed:?}"
    );
    let leftover_tmp = fs::read_dir(node.store.root_dir())
        .expect("list")
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"));
    assert!(!leftover_tmp, "the refused stream left its staged file");
    assert_orphan_kept_and_create_resumes(&node, &orphan_key);
}

/// A backup restore never creates a vault beside an orphan key, and it is
/// refused as a whole: another vault in the same bundle is not written either.
#[test]
fn a_restore_beside_an_orphan_key_is_refused_whole() {
    let node = Fixture::new();
    let orphan_key = interrupted_create(&node);
    let other = VaultId::generate().expect("id");
    let other_envelope = seal_vault_envelope(
        &other,
        1,
        &VaultKey::from_bytes([0x46u8; 32]),
        "req-1",
        b"other",
    )
    .expect("seal");
    let restored = node.store.restore_encrypted_backup(&BackupBundle {
        version: 1,
        envelopes: vec![other_envelope.clone(), node.envelope(1)],
    });
    assert!(
        matches!(restored, Err(StorageError::ProofRefused)),
        "restore beside an orphan: {restored:?}"
    );
    assert!(
        !node.store.envelope_path(&other).exists(),
        "a refused restore wrote part of its bundle"
    );
    // The refusal must come from the orphan, not from the other vault: the
    // same vault restored without the orphan's envelope is accepted.
    let clean = node
        .store
        .restore_encrypted_backup(&BackupBundle {
            version: 1,
            envelopes: vec![other_envelope],
        })
        .expect("a restore with no orphan beside it");
    assert_eq!(clean.restored_vaults, 1);
    assert!(node.store.envelope_path(&other).exists());
    assert_orphan_kept_and_create_resumes(&node, &orphan_key);
}

/// A wrap alone (the create stopped after its first side file) blocks a
/// grant-only create too: the check covers either file, not just the key.
#[test]
fn an_orphan_wrap_alone_blocks_a_grant_only_create() {
    let node = Fixture::new();
    interrupted_create(&node);
    fs::remove_file(node.store.write_key_path(&node.vault_id)).expect("drop key");
    let refused = node.put(&node.envelope(1));
    assert!(
        matches!(refused, Err(StorageError::ProofRefused)),
        "grant-only create beside an orphan wrap: {refused:?}"
    );
    assert!(!node.store.envelope_path(&node.vault_id).exists());
}

/// Without orphan files the grant-only paths still create keyless vaults as
/// before, so the new check refuses only what it should.
#[test]
fn grant_only_creates_without_orphans_still_work() {
    let node = Fixture::new();
    node.put(&node.envelope(1)).expect("grant-only create");
    assert!(
        node.store
            .write_key(&node.vault_id)
            .expect("read key")
            .is_none()
    );
    let other = VaultId::generate().expect("id");
    node.create_other(&other)
        .expect("another grant-only create");
}

/// Stages `envelope` as a stream would: a `0600` temp file in the vault
/// folder named like a stream's, holding the serialized envelope. Returns its
/// path, for [`SecretsNodeStore::commit_staged_file`].
fn stage(node: &Fixture, envelope: &VaultEnvelope) -> PathBuf {
    use std::io::Write as _;
    node.store.ensure_vault_dir().expect("dir");
    let tmp = node.store.root_dir().join(format!(
        ".stream.{}.0000000000000000.tmp",
        envelope.vault_id.as_str()
    ));
    let mut file = create_private_file(&tmp).expect("staged file");
    file.write_all(&serde_json::to_vec(envelope).expect("serialize"))
        .expect("write staged file");
    tmp
}

/// `commit_staged_file` itself checks the limits, not only the stream that
/// calls it (#830, node host re-check P3). Since S2 a staged commit never
/// creates a vault (`a_stream_never_creates_a_vault`), so the limits it meets
/// are those of an update to a keyless vault. A staged update one byte over
/// the byte cap is refused with the generic limit error, its staged file is
/// removed, and the stored generation stays; the same update with exactly its
/// size allowed is committed. With a vault cap of one, an update of the one
/// vault is committed too, because the vault it replaces is not counted twice.
#[test]
fn a_staged_commit_honours_the_vault_and_byte_caps() {
    // A larger payload than `Fixture::envelope`'s, so generation 1 fits under
    // a cap that generation 2 is one byte over.
    let grown = |node: &Fixture| {
        seal_vault_envelope(
            &node.vault_id,
            2,
            &VaultKey::from_bytes([0x45u8; 32]),
            "req-2",
            &[0x67u8; 256],
        )
        .expect("seal")
    };
    let size = |envelope: &VaultEnvelope| {
        u64::try_from(serde_json::to_vec(envelope).expect("serialize").len()).expect("size fits")
    };
    let byte_cap = |bytes| StorageLimits {
        bytes,
        ..StorageLimits::default()
    };
    let probe = Fixture::new();
    let (first, second) = (size(&probe.envelope(1)), size(&grown(&probe)));
    assert!(first < second, "generation 2 is the larger one");

    let tight = Fixture::limited(byte_cap(second - 1));
    tight
        .put(&tight.envelope(1))
        .expect("keyless vault under the cap");
    let envelope = grown(&tight);
    let tmp = stage(&tight, &envelope);
    let refused = tight.store.commit_staged_file(&tmp, 1, &envelope);
    assert!(
        is_storage_full(&refused),
        "staged update over the byte cap: {refused:?}"
    );
    assert!(!tmp.exists(), "a refused commit kept its staged file");
    assert_eq!(
        tight.stored_generation(),
        1,
        "the refused update changed the vault"
    );

    let exact = Fixture::limited(byte_cap(second));
    exact
        .put(&exact.envelope(1))
        .expect("keyless vault under the cap");
    let envelope = grown(&exact);
    let tmp = stage(&exact, &envelope);
    let receipt = exact
        .store
        .commit_staged_file(&tmp, 1, &envelope)
        .expect("staged update of exactly the cap");
    assert_eq!(receipt.generation, 2);
    assert_eq!(exact.stored_generation(), 2);
    assert!(!tmp.exists());

    let one = Fixture::limited(vault_cap(1));
    one.put(&one.envelope(1)).expect("the one vault");
    let envelope = grown(&one);
    let tmp = stage(&one, &envelope);
    one.store
        .commit_staged_file(&tmp, 1, &envelope)
        .expect("a staged update of the one vault under a vault cap of one");
    assert_eq!(one.stored_generation(), 2);
}

/// `commit_staged_file` itself refuses to create a vault beside an interrupted
/// proven create's `.wkey`/`.wrap`: the result is `ProofRefused`, the staged
/// file is removed, the orphan files stay, and the interrupted create sent
/// again still lands. Before this test the refusal was pinned only through
/// `VaultWriteStream` (#830, node host re-check P3).
#[test]
fn a_staged_commit_beside_an_orphan_key_is_refused() {
    let node = Fixture::new();
    let orphan_key = interrupted_create(&node);
    let envelope = node.envelope(1);
    let tmp = stage(&node, &envelope);
    let refused = node.store.commit_staged_file(&tmp, 0, &envelope);
    assert!(
        matches!(refused, Err(StorageError::ProofRefused)),
        "staged commit beside an orphan: {refused:?}"
    );
    assert!(!tmp.exists(), "the refused commit kept its staged file");
    assert_orphan_kept_and_create_resumes(&node, &orphan_key);
}
