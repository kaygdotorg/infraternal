//! Reapply ordered edits to the latest authenticated workspace, including after
//! an offline start or a lost save reply. The layout core defines each edit.

use super::{Checkpoint, Envelope, Error, MAX_REVISION, MAX_WORKSPACE_BYTES, WorkspaceKey, decode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroizing;

/// Bound both stored receipts and client-side merge work.
const MAX_WRITERS: usize = 128;
/// Number of unconfirmed intents a device may hold.
const MAX_PENDING: usize = 1024;
/// Includes the base64 remote snapshot and the pending edits.
const MAX_CACHE_BYTES: usize = 3 * MAX_WORKSPACE_BYTES;

/// A persistent local writer ID. Its digits work as JSON object keys.
type WriterId = u128;

/// Encrypted payload. A receipt is the highest contiguous edit applied for a writer.
#[derive(Serialize, Deserialize)]
struct Document<T> {
    /// Layout and view owned by the caller.
    layout: T,
    /// Kept with each new head so a lost reply cannot cause a second application.
    receipts: BTreeMap<WriterId, u64>,
}

/// Local sync state for one independent writer. The platform persists the
/// encrypted journal atomically and gives each concurrent writer its own journal.
pub struct Sync<I> {
    /// Latest verified remote body. Loading and rendering require the account key.
    head: Option<Envelope>,
    /// Last authenticated remote identity, retained independently by the platform.
    checkpoint: Option<Checkpoint>,
    /// Persistent identity for retrying edits across restart.
    writer: WriterId,
    /// The first pending edit's sequence, or the next sequence when empty.
    first: u64,
    /// Edits stay pending until the decrypted head confirms their receipt.
    pending: VecDeque<I>,
}

/// Encrypted representation of an offline start. Each cache belongs to one writer.
#[derive(Serialize, Deserialize)]
struct Cache<I> {
    /// Latest authenticated snapshot.
    head: Option<Envelope>,
    /// Stable writer identity.
    writer: WriterId,
    /// Sequence of the first pending edit.
    first: u64,
    /// Ordered unconfirmed edits.
    pending: VecDeque<I>,
}

impl<I> Default for Sync<I> {
    /// Start a writer with no authenticated remote head.
    fn default() -> Self {
        Self {
            head: None,
            checkpoint: None,
            writer: rand::random(),
            first: 1,
            pending: VecDeque::new(),
        }
    }
}

impl<I: Serialize + DeserializeOwned> Sync<I> {
    /// Authenticate the persisted journal and verify its snapshot against an
    /// independently retained checkpoint, if available.
    ///
    /// # Errors
    /// Refuses malformed state, a foreign key or a superseded checkpoint.
    pub fn restore(
        key: &WorkspaceKey<'_>,
        sealed: &str,
        minimum: Option<Checkpoint>,
    ) -> Result<Self, Error> {
        let bytes = decode(sealed, MAX_CACHE_BYTES)?;
        let plaintext = key.decrypt(&key.aad(b"journal", 0, None), &bytes)?;
        let cache: Cache<I> = serde_json::from_slice(&plaintext).map_err(|_| Error::Invalid)?;
        let checkpoint = cache
            .head
            .as_ref()
            .map(|head| key.open(head).map(|(id, _)| id))
            .transpose()?;
        verify_progress(minimum, checkpoint, cache.head.as_ref())?;
        if cache.first == 0
            || end(cache.first, cache.pending.len()).is_none()
            || cache.pending.len() > MAX_PENDING
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            head: cache.head,
            checkpoint,
            writer: cache.writer,
            first: cache.first,
            pending: cache.pending,
        })
    }

    /// Seal the last authenticated head and all unconfirmed edits for offline use.
    /// Persist this before sending a prepared write or replacing the local anchor.
    ///
    /// # Errors
    /// Refuses a journal above its size limit or a serialization/sealing failure.
    pub fn journal(&self, key: &WorkspaceKey<'_>) -> Result<String, Error> {
        /// Borrow the cache contents without cloning the snapshot or any intents.
        #[derive(Serialize)]
        struct Journal<'a, I> {
            head: &'a Option<Envelope>,
            writer: WriterId,
            first: u64,
            pending: &'a VecDeque<I>,
        }
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&Journal {
                head: &self.head,
                writer: self.writer,
                first: self.first,
                pending: &self.pending,
            })
            .map_err(|_| Error::Invalid)?,
        );
        key.encrypt(&key.aad(b"journal", 0, None), &plaintext, MAX_CACHE_BYTES)
    }

    /// Return the last authenticated remote head for platform checkpoint storage.
    #[must_use]
    pub const fn checkpoint(&self) -> Option<Checkpoint> {
        self.checkpoint
    }

    /// Append one local edit in order. Save the journal before acknowledging it locally.
    ///
    /// # Errors
    /// Refuses to exceed the pending intent or sequence limit.
    pub fn queue(&mut self, intent: I) -> Result<(), Error> {
        if self.pending.len() == MAX_PENDING || end(self.first, self.pending.len() + 1).is_none() {
            return Err(Error::TooLarge);
        }
        self.pending.push_back(intent);
        Ok(())
    }

    /// Accept the server's current snapshot, trimming only edits it confirms.
    /// An empty head is valid only before this client has seen its first head.
    ///
    /// # Errors
    /// Refuses invalid plaintext, authentication failure or a contradictory head.
    pub fn accept<T: DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        envelope: Option<Envelope>,
    ) -> Result<(), Error> {
        let Some(envelope) = envelope else {
            return verify_progress(self.checkpoint, None, None);
        };
        let (checkpoint, plaintext) = key.open(&envelope)?;
        verify_progress(self.checkpoint, Some(checkpoint), Some(&envelope))?;
        let document: Document<T> = read_document(&plaintext)?;
        let confirmed = document
            .receipts
            .get(&self.writer)
            .copied()
            .unwrap_or_default();
        let next = confirmed + 1;
        let end = end(self.first, self.pending.len()).ok_or(Error::Invalid)?;
        if !(self.first..=end).contains(&next) {
            return Err(Error::Rollback);
        }
        let consumed = usize::try_from(next - self.first).map_err(|_| Error::Invalid)?;
        self.pending.drain(..consumed);
        self.first = next;
        self.head = Some(envelope);
        self.checkpoint = Some(checkpoint);
        Ok(())
    }

    /// Restore the local layout from the cached head and pending edits, with no
    /// connection required. The caller provides the layout's edit semantics.
    ///
    /// # Errors
    /// Refuses invalid stored data or an edit that the caller could not apply.
    pub fn offline<T: Default + DeserializeOwned>(
        &self,
        key: &WorkspaceKey<'_>,
        apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<T, Error> {
        self.rebase(key, apply).map(|document| document.layout)
    }

    /// Prepare a CAS write, or return `None` if there are no edits. On conflict,
    /// accept the latest snapshot and prepare again. The save reply by itself
    /// never consumes edits. The caller can retry the exact prepared envelope.
    ///
    /// # Errors
    /// Refuses invalid data, exhausted writer receipts, or oversized snapshots.
    pub fn prepare<T: Default + Serialize + DeserializeOwned>(
        &self,
        key: &WorkspaceKey<'_>,
        apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<Option<Envelope>, Error> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        let mut document = self.rebase(key, apply)?;
        if document.receipts.len() == MAX_WRITERS && !document.receipts.contains_key(&self.writer) {
            return Err(Error::WritersFull);
        }
        let receipt = end(self.first, self.pending.len()).ok_or(Error::Invalid)? - 1;
        document.receipts.insert(self.writer, receipt);
        let plaintext = Zeroizing::new(serde_json::to_vec(&document).map_err(|_| Error::Invalid)?);
        key.seal(self.checkpoint, &plaintext).map(Some)
    }

    /// Apply local edits in order to the last authenticated layout.
    fn rebase<T: Default + DeserializeOwned>(
        &self,
        key: &WorkspaceKey<'_>,
        mut apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<Document<T>, Error> {
        let mut document = if let Some(head) = &self.head {
            let (_, plaintext) = key.open(head)?;
            read_document(&plaintext)?
        } else {
            Document {
                layout: T::default(),
                receipts: BTreeMap::new(),
            }
        };
        for intent in &self.pending {
            apply(&mut document.layout, intent)?;
        }
        Ok(document)
    }
}

/// The exclusive upper end of a contiguous local intent sequence.
fn end(first: u64, len: usize) -> Option<u64> {
    first
        .checked_add(u64::try_from(len).ok()?)
        .filter(|end| *end <= MAX_REVISION + 1)
}

/// Parse authenticated layout data and enforce the receipt bounds.
fn read_document<T: DeserializeOwned>(plaintext: &[u8]) -> Result<Document<T>, Error> {
    let document: Document<T> = serde_json::from_slice(plaintext).map_err(|_| Error::Invalid)?;
    if document.receipts.len() > MAX_WRITERS
        || document
            .receipts
            .values()
            .any(|value| !(1..=MAX_REVISION).contains(value))
    {
        return Err(Error::Invalid);
    }
    Ok(document)
}

/// Detect a rollback, replacement at a known revision, or divergent immediate successor.
/// A client that missed revisions may accept a newer authenticated checkpoint. It needs
/// an independent history witness to prove ancestry across a gap.
fn verify_progress(
    minimum: Option<Checkpoint>,
    received: Option<Checkpoint>,
    envelope: Option<&Envelope>,
) -> Result<(), Error> {
    let Some(minimum) = minimum else {
        return Ok(());
    };
    let received = received.ok_or(Error::Rollback)?;
    if received.revision < minimum.revision
        || (received.revision == minimum.revision && received != minimum)
        || (received.revision == minimum.revision + 1
            && envelope.and_then(Envelope::parent) != Some(minimum))
    {
        return Err(Error::Rollback);
    }
    Ok(())
}

/// Check the account binding, journal restore, rollback and pending edit receipts.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::unlock::AccountDek;

    /// A deliberately non-idempotent append detects duplicate intent application.
    fn append(layout: &mut Vec<u32>, intent: &u32) -> Result<(), Error> {
        if *intent == 0 {
            return Err(Error::Edit);
        }
        layout.push(*intent);
        Ok(())
    }

    /// Recover a lost save reply through another writer's newer receipt.
    #[test]
    fn offline_restart_and_conflict_merge_keep_each_intent_once() {
        let dek = AccountDek::generate();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut a = Sync::default();
        let mut b = Sync::default();
        a.queue(1).unwrap();
        let journal = a.journal(&key).unwrap();
        let a1 = a.prepare(&key, append).unwrap().unwrap();
        let mut a: Sync<u32> = Sync::restore(&key, &journal, a.checkpoint()).unwrap();

        b.queue(2).unwrap();
        let b1 = b.prepare(&key, append).unwrap().unwrap();
        assert_eq!(b1.parent(), a1.parent());
        b.accept::<Vec<u32>>(&key, Some(a1)).unwrap();
        let b2 = b.prepare(&key, append).unwrap().unwrap();
        // A was offline and missed its own save confirmation and the first head.
        a.accept::<Vec<u32>>(&key, Some(b2.clone())).unwrap();
        assert_eq!(a.offline(&key, append).unwrap(), [1, 2]);
        assert!(a.prepare(&key, append).unwrap().is_none());

        let minimum = a.checkpoint();
        a.queue(3).unwrap();
        let journal = a.journal(&key).unwrap();
        let restarted: Sync<u32> = Sync::restore(&key, &journal, minimum).unwrap();
        assert_eq!(restarted.offline(&key, append).unwrap(), [1, 2, 3]);
        assert_eq!(
            restarted.prepare(&key, append).unwrap().unwrap().parent(),
            Some(b2.checkpoint().unwrap())
        );
    }

    /// Reject stale or forked authenticated heads, including a missing head.
    #[test]
    fn local_checkpoint_rejects_a_replayed_or_forked_snapshot() {
        let dek = AccountDek::generate();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut a = Sync::default();
        let mut b = Sync::default();
        a.queue(1).unwrap();
        b.queue(2).unwrap();
        let b1 = b.prepare(&key, append).unwrap().unwrap();
        let a1 = a.prepare(&key, append).unwrap().unwrap();
        a.accept::<Vec<u32>>(&key, Some(a1.clone())).unwrap();
        let old_journal = a.journal(&key).unwrap();
        assert_eq!(a.accept::<Vec<u32>>(&key, None), Err(Error::Rollback));
        assert_eq!(
            a.accept::<Vec<u32>>(&key, Some(b1.clone())),
            Err(Error::Rollback)
        );

        b.accept::<Vec<u32>>(&key, Some(b1)).unwrap();
        b.queue(3).unwrap();
        let b2 = b.prepare(&key, append).unwrap().unwrap();
        assert_eq!(a.accept::<Vec<u32>>(&key, Some(b2)), Err(Error::Rollback));
        a.queue(4).unwrap();
        let a2 = a.prepare(&key, append).unwrap().unwrap();
        a.accept::<Vec<u32>>(&key, Some(a2)).unwrap();
        assert_eq!(a.accept::<Vec<u32>>(&key, Some(a1)), Err(Error::Rollback));
        assert!(matches!(
            Sync::<u32>::restore(&key, &old_journal, a.checkpoint()),
            Err(Error::Rollback)
        ));
    }

    /// Verify account scope, authenticated revisions, randomized encryption, and input limits.
    #[test]
    fn envelopes_bind_account_revision_and_parent() {
        let dek = AccountDek::generate();
        let other_dek = AccountDek::generate();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let other_account = WorkspaceKey::new("bob", &dek).unwrap();
        let other_key = WorkspaceKey::new("alice", &other_dek).unwrap();
        let parent = key.seal(None, b"first").unwrap().checkpoint().unwrap();
        let second = key.seal(Some(parent), b"second").unwrap();
        assert_ne!(
            second.checkpoint(),
            key.seal(Some(parent), b"second").unwrap().checkpoint()
        );
        assert_eq!(key.open(&second).unwrap().1.as_slice(), b"second");
        assert_eq!(other_account.open(&second), Err(Error::Authentication));
        assert_eq!(other_key.open(&second), Err(Error::Authentication));
        let mut bad = second;
        bad.parent.as_mut().unwrap().digest[0] ^= 1;
        assert_eq!(key.open(&bad), Err(Error::Authentication));
        bad.revision += 1;
        assert_eq!(key.open(&bad), Err(Error::Invalid));
        assert!(matches!(
            key.seal(None, &vec![0; MAX_WORKSPACE_BYTES + 1]),
            Err(Error::TooLarge)
        ));
    }
}
