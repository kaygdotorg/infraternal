//! Rebase ordered edits over authenticated coordinator state and retain an
//! encrypted recovery journal when the coordinator has been restored.

// SPDX-License-Identifier: AGPL-3.0-only

use super::{Checkpoint, Envelope, Error, MAX_REVISION, MAX_WORKSPACE_BYTES, WorkspaceKey, decode};
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, Write},
};
use zeroize::{Zeroize as _, Zeroizing};

/// Maximum number of recent writer receipts in one snapshot.
const MAX_WRITERS: usize = 128;
/// Recent authenticated parents carried in each snapshot. A wider gap requires recovery.
const MAX_ANCESTORS: usize = 64;
/// Number of unconfirmed intents a writer may hold.
const MAX_PENDING: usize = 1024;
/// Includes the base64 coordinator snapshot and all pending edits.
const MAX_CACHE_BYTES: usize = 3 * MAX_WORKSPACE_BYTES;

/// Keeps the recovery archive small enough to write alongside the active journal.
const MAX_HISTORY_BYTES: usize = MAX_CACHE_BYTES;
/// An active journal, recent confirmed edits, and their outer CBOR fields.
const MAX_ENCRYPTED_JOURNAL_BYTES: usize = MAX_CACHE_BYTES + MAX_HISTORY_BYTES + 256;

/// Persistent random identity, stored as a fixed 16-byte value.
type WriterId = [u8; 16];

/// Draw a new writer identity from the same source as the Secrets vault IDs.
fn new_writer() -> Result<WriterId, Error> {
    crate::os_random::array().map_err(|_| Error::RandomUnavailable)
}

/// An authenticated receipt confirms a contiguous sequence from one writer.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Receipt {
    /// Highest applied sequence for this writer.
    through: u64,
    /// Revision that last wrote this receipt.
    revision: u64,
}

/// Encrypted coordinator payload. Eviction records the revision through which
/// a missing receipt can no longer prove an attempted write did not commit.
#[derive(Serialize, Deserialize)]
struct Document<T> {
    /// Layout and view owned by the caller.
    layout: T,
    /// Bounded recent receipts, carried forward by every writer.
    #[serde(deserialize_with = "read_receipts")]
    receipts: BTreeMap<WriterId, Receipt>,
    /// Highest revision of any evicted receipt.
    retired_through: u64,
    /// Consecutive ancestor identities ending at the envelope's exact parent.
    ancestry: Bounded<Checkpoint, MAX_ANCESTORS>,
}

/// Bounds item allocation independently of the containing record byte limit.
#[derive(Serialize)]
#[serde(transparent)]
struct Bounded<T, const N: usize>(VecDeque<T>);

impl<T, const N: usize> std::ops::Deref for Bounded<T, N> {
    type Target = VecDeque<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T, const N: usize> std::ops::DerefMut for Bounded<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Bounded<T, N> {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        /// Reads one item at a time and checks for an excess item without parsing it.
        struct Items<T, const N: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Items<T, N> {
            type Value = Bounded<T, N>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "at most {N} items")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = VecDeque::new();
                while items.len() < N {
                    let Some(item) = seq.next_element()? else {
                        return Ok(Bounded(items));
                    };
                    items.push_back(item);
                }
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom("too many workspace items"));
                }
                Ok(Bounded(items))
            }
        }
        input.deserialize_seq(Items(std::marker::PhantomData))
    }
}

/// Read at most one entry per writer, with a hard receipt count bound.
fn read_receipts<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<WriterId, Receipt>, D::Error> {
    /// Reads receipt values only up to the configured count.
    struct Receipts;
    impl<'de> Visitor<'de> for Receipts {
        type Value = BTreeMap<WriterId, Receipt>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_WRITERS} workspace receipts")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut receipts = BTreeMap::new();
            while let Some(writer) = map.next_key()? {
                if receipts.len() == MAX_WRITERS || receipts.contains_key(&writer) {
                    return Err(serde::de::Error::custom(
                        "invalid workspace receipt count or writer",
                    ));
                }
                receipts.insert(writer, map.next_value()?);
            }
            Ok(receipts)
        }
    }
    input.deserialize_map(Receipts)
}

/// Serializable journal shared by the owned reader and borrowed writer.
#[derive(Serialize, Deserialize)]
struct Journal<H, P> {
    /// Latest authenticated snapshot.
    head: H,
    /// Stable writer identity.
    writer: WriterId,
    /// Sequence of the first pending edit.
    first: u64,
    /// Ordered unconfirmed edits.
    pending: P,
    /// Revision of the write that may still be in flight.
    attempt: Option<u64>,
    /// The reason saves paused: unproven history, ambiguous receipts, or a size refusal.
    pause: Pause,
}

/// Keep the pause field the same encoded size so it fits even in a full journal.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Pause {
    /// Normal saves can continue.
    #[serde(rename = "0")]
    None,
    /// Preserve the authenticated head when recovering.
    #[serde(rename = "1")]
    PreserveHistory,
    /// A separate decision is required to adopt an unproven coordinator head.
    #[serde(rename = "2")]
    CoordinatorRestore,
}

/// The sealed local record includes the active writer and its recent confirmed edits.
#[derive(Serialize, Deserialize)]
struct Local<J, H> {
    /// The live writer and its unconfirmed edits.
    active: J,
    /// Recent confirmed edits for a coordinator restore.
    history: H,
    /// Authenticated journal version, independent of the coordinator and receipts.
    stamp: JournalStamp,
}

/// A batch of edits this device observed committing at one revision.
#[derive(Serialize, Deserialize)]
struct Confirmed<P> {
    /// Revision that confirmed this batch.
    revision: u64,
    /// Edits in their original order.
    edits: P,
    /// Serialized size, rebuilt when opening a journal.
    #[serde(skip)]
    bytes: usize,
}

/// Bounded local history. A saved snapshot still contains the full local view
/// if older confirmed edits must leave the individual recovery list.
#[derive(Serialize, Deserialize)]
struct History<I> {
    /// Recent confirmed batches in commit order.
    batches: Bounded<Confirmed<Bounded<I, MAX_PENDING>>, MAX_PENDING>,
    /// Latest omitted commit revision, so the adapter can flag partial recovery.
    omitted_through: u64,
    /// Total encoded bytes, excluding the small history wrapper.
    #[serde(skip)]
    bytes: usize,
}

impl<I: Serialize> History<I> {
    /// Start with no confirmed history.
    fn empty() -> Self {
        Self {
            batches: Bounded(VecDeque::new()),
            omitted_through: 0,
            bytes: 0,
        }
    }

    /// Rebuild size accounting and reject inconsistent sealed history on restore.
    fn validate(&mut self, revision: u64) -> Result<(), Error> {
        let mut previous = self.omitted_through;
        self.bytes = 0;
        if previous > revision || self.batches.len() > MAX_PENDING {
            return Err(Error::Invalid);
        }
        for batch in &mut *self.batches {
            if batch.revision <= previous
                || batch.revision > revision
                || batch.edits.is_empty()
                || batch.edits.len() > MAX_PENDING
            {
                return Err(Error::Invalid);
            }
            previous = batch.revision;
            batch.bytes = measure_size(batch)? + 1;
            self.bytes += batch.bytes;
            if self.bytes > MAX_HISTORY_BYTES {
                return Err(Error::TooLarge);
            }
        }
        Ok(())
    }

    /// Keep the newest confirmed batches. Old contents remain in the saved view.
    fn record(&mut self, revision: u64, edits: VecDeque<I>, bytes: usize) {
        self.batches.push_back(Confirmed {
            revision,
            edits: Bounded(edits),
            bytes,
        });
        self.bytes += bytes;
        while self.bytes > MAX_HISTORY_BYTES || self.batches.len() > MAX_PENDING {
            let Some(oldest) = self.batches.pop_front() else {
                break;
            };
            self.bytes -= oldest.bytes;
            self.omitted_through = oldest.revision;
        }
    }
}

/// A borrowed journal excluding a confirmed prefix of pending edits.
struct Pending<'a, I> {
    /// Pending edit queue.
    edits: &'a VecDeque<I>,
    /// Number of edits to skip at the front.
    consumed: usize,
    /// Maximum edits to serialize from that point.
    limit: usize,
}

impl<I: Serialize> Serialize for Pending<'_, I> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.edits.iter().skip(self.consumed).take(self.limit))
    }
}

/// Count serialized bytes up to the journal limit without copying the ciphertext.
#[derive(Default)]
struct JournalSize(usize);

impl Write for JournalSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        if self.0 > MAX_CACHE_BYTES {
            return Err(io::Error::other("workspace journal too large"));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Collect CBOR without ever growing the plaintext beyond its record limit.
struct BoundedRecord {
    /// Wiped even when serialization stops partway through a record.
    bytes: Zeroizing<Vec<u8>>,
    /// Plaintext limit of the destination record.
    limit: usize,
    /// Distinguishes capacity refusals from other serialization errors.
    overflow: bool,
}

impl Write for BoundedRecord {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if chunk.len() > self.limit - self.bytes.len() {
            self.overflow = true;
            return Err(io::Error::other("workspace record too large"));
        }
        if self.bytes.capacity() - self.bytes.len() < chunk.len() {
            let capacity = (self.bytes.capacity() * 2)
                .max(self.bytes.len() + chunk.len())
                .min(self.limit);
            let mut replacement = Zeroizing::new(Vec::with_capacity(capacity));
            replacement.extend_from_slice(&self.bytes);
            self.bytes = replacement;
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Local sync state. Give each concurrently active writer a separate journal.
/// Keep that journal across reloads and persist it before sending a save.
///
/// Use edit and layout types that wipe sensitive allocations when dropped,
/// including fields owned by partially parsed values. On lock, drop this
/// state, all open views and recoveries, and any adapter-owned copies. Reopen
/// from the encrypted journal only after the account key is unlocked again.
pub struct Sync<I> {
    /// The current writer's durable state.
    state: Journal<Option<Envelope>, Bounded<I, MAX_PENDING>>,
    /// This device's recently confirmed edits.
    history: History<I>,
    /// Last authenticated identity. Retain it independently of the journal.
    checkpoint: Option<Checkpoint>,
    /// Last version sealed by this journal, even when its receipt writer changes.
    stamp: JournalStamp,
}

/// Persist separately in protected platform storage for each local journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalStamp {
    /// Stable journal identity. Receipt eviction may rotate the separate receipt writer.
    identity: [u8; 16],
    /// Increases with each seal, even without a coordinator save.
    generation: u64,
    /// Distinguishes two seals of the same generation after a crash and restart.
    seal: [u8; 16],
}

/// An encrypted journal and the matching metadata for its protected storage slot.
pub struct SealedJournal {
    /// Ciphertext to stage before committing the protected stamp.
    pub sealed: String,
    /// The commit point. Send edits or update the checkpoint only after pinning.
    pub stamp: JournalStamp,
}

/// The file that authenticated at the protected stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalSource {
    /// The active file already holds the committed record.
    Active,
    /// Finish promoting this file before staging another save.
    Staged,
}

/// Durable storage operations for one local journal and its protected stamp.
pub trait JournalStorage {
    /// Platform storage error.
    type Error;

    /// Write and sync a separate staged file, leaving the committed file intact.
    ///
    /// # Errors
    /// Returns an error if the staged file or its directory cannot be synced.
    fn stage(&mut self, sealed: &str) -> Result<(), Self::Error>;

    /// Atomically pin the exact stamp in protected storage.
    ///
    /// # Errors
    /// Returns an error if the stamp cannot be committed.
    fn pin(&mut self, stamp: JournalStamp) -> Result<(), Self::Error>;

    /// Atomically rename the staged file over the active file and sync the directory.
    ///
    /// # Errors
    /// Returns an error if the replacement cannot finish durably.
    fn promote(&mut self) -> Result<(), Self::Error>;
}

impl SealedJournal {
    /// Commit a staged ciphertext, then promote it. Serialize calls per journal.
    /// After any interruption, resolve the pinned generation before staging again.
    ///
    /// # Errors
    /// Returns the first error from platform storage. Promotion can fail after
    /// the pin has committed the edit. Read the pin and resolve the committed
    /// file before retrying. A caller that acknowledges at the pin must finish
    /// promotion before reusing the staged slot.
    pub fn commit<S: JournalStorage>(&self, storage: &mut S) -> Result<(), S::Error> {
        storage.stage(&self.sealed)?;
        storage.pin(self.stamp)?;
        storage.promote()
    }
}

/// Initial view after explicit recovery from a restored coordinator.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RestoreView {
    /// Open the restored coordinator view. The archived local edits stay available.
    Coordinator,
    /// Open the archived view locally for review. The new sync still starts at the coordinator.
    Local,
}

/// Open the coordinator view after a restore, as decided in D432.
pub const DEFAULT_RESTORE_VIEW: RestoreView = RestoreView::Coordinator;

/// New sync state plus the old journal, which the caller saves before using it.
pub struct Recovery<I, T> {
    /// Sync anchored to the restored coordinator, with its own writer identity.
    pub current: Sync<I>,
    /// Encrypted archive of the previous head and all pending edits.
    pub archived_journal: SealedJournal,
    /// Independent checkpoint for reopening the archived journal.
    pub archived_checkpoint: Option<Checkpoint>,
    /// View to open under the selected policy. It does not issue writes.
    pub initial_view: T,
    /// Latest verified common checkpoint, if either history still retains it.
    pub common: RecoveryPoint,
}

/// Verified recovery boundary. With no proof, offer all retained edits.
#[derive(Clone, Copy)]
pub struct RecoveryPoint(Option<Checkpoint>);

impl<I: Serialize> Sync<I> {
    /// Create a new writer only when there is no existing journal for it.
    ///
    /// # Errors
    /// Returns an error if the operating system cannot supply a writer ID.
    pub fn new() -> Result<Self, Error> {
        let writer = new_writer()?;
        Ok(Self {
            state: Journal {
                head: None,
                writer,
                first: 1,
                pending: Bounded(VecDeque::new()),
                attempt: None,
                pause: Pause::None,
            },
            history: History::empty(),
            checkpoint: None,
            stamp: JournalStamp {
                identity: writer,
                generation: 0,
                seal: [0; 16],
            },
        })
    }
}

impl<I: Serialize + DeserializeOwned> Sync<I> {
    /// Open a journal on a platform that has no protected storage.
    /// The checkpoint checks coordinator history. It cannot detect a replacement
    /// journal anchored at the same checkpoint.
    ///
    /// # Errors
    /// Refuses malformed state, a foreign key, or a rejected coordinator head.
    pub fn restore_unprotected(
        key: &WorkspaceKey<'_>,
        sealed: &str,
        minimum: Option<Checkpoint>,
    ) -> Result<Self, Error> {
        Self::restore(key, sealed, minimum, None)
    }

    /// Decode one journal and check its exact stamp when using protected storage.
    fn restore(
        key: &WorkspaceKey<'_>,
        sealed: &str,
        minimum: Option<Checkpoint>,
        protected: Option<JournalStamp>,
    ) -> Result<Self, Error> {
        let bytes = decode(sealed, MAX_ENCRYPTED_JOURNAL_BYTES)?;
        let mut plaintext = key.decrypt(&key.aad(b"journal", 0, None), &bytes)?;
        let Local {
            active: state,
            mut history,
            stamp,
        }: Local<Journal<Option<Envelope>, Bounded<I, MAX_PENDING>>, History<I>> =
            parse_record(&mut plaintext)?;
        if stamp.generation == 0 {
            return Err(Error::Invalid);
        }
        if protected.is_some_and(|saved| saved != stamp) {
            return Err(Error::JournalReplaced);
        }
        check_size(&state)?;
        let head = state
            .head
            .as_ref()
            .map(|head| open_document::<IgnoredAny>(key, head))
            .transpose()?;
        verify_progress(minimum, head.as_ref())?;
        let checkpoint = head.map(|(checkpoint, _)| checkpoint);
        if state.first == 0
            || end(state.first, state.pending.len()).is_none()
            || state.pending.len() > MAX_PENDING
            || state.attempt.is_some_and(|revision| {
                state.pending.is_empty() || super::next_revision(checkpoint) != Ok(revision)
            })
        {
            return Err(Error::Invalid);
        }
        history.validate(checkpoint.map_or(0, |head| head.revision))?;
        Ok(Self {
            state,
            history,
            checkpoint,
            stamp,
        })
    }

    /// Open the exact committed generation from the active or staged file.
    /// With no pin, only the absence of both files permits a fresh journal.
    /// Pass an existing unreadable or oversized file as `Some("")` if the
    /// adapter rejects it before reading. Reserve `None` for a missing file.
    ///
    /// # Errors
    /// Refuses existing files without a pin, or a pin without a matching file.
    /// Report protected-storage read failures before calling this method.
    pub fn restore_committed(
        key: &WorkspaceKey<'_>,
        active: Option<&str>,
        staged: Option<&str>,
        minimum: Option<Checkpoint>,
        stamp: Option<JournalStamp>,
    ) -> Result<Option<(Self, JournalSource)>, Error> {
        let Some(stamp) = stamp else {
            return if active.is_none() && staged.is_none() {
                Ok(None)
            } else {
                Err(Error::JournalReplaced)
            };
        };
        for (file, source) in [
            (active, JournalSource::Active),
            (staged, JournalSource::Staged),
        ] {
            let Some(sealed) = file else { continue };
            match Self::restore(key, sealed, minimum, Some(stamp)) {
                Err(
                    Error::JournalReplaced
                    | Error::Authentication
                    | Error::Invalid
                    | Error::TooLarge,
                ) => {}
                result => return result.map(|sync| Some((sync, source))),
            }
        }
        Err(Error::JournalReplaced)
    }

    /// Seal a new journal generation. Commit it before sending a save.
    ///
    /// # Errors
    /// Refuses a journal above its byte limit or a serialization/sealing failure.
    pub fn journal(&mut self, key: &WorkspaceKey<'_>) -> Result<SealedJournal, Error> {
        let stamp = JournalStamp {
            generation: self.stamp.generation.checked_add(1).ok_or(Error::Invalid)?,
            seal: crate::os_random::array().map_err(|_| Error::RandomUnavailable)?,
            ..self.stamp
        };
        let plaintext = bounded_record(
            &Local {
                active: &self.state,
                history: &self.history,
                stamp,
            },
            MAX_ENCRYPTED_JOURNAL_BYTES,
        )?;
        let sealed = key.encrypt(
            &key.aad(b"journal", 0, None),
            &plaintext,
            MAX_ENCRYPTED_JOURNAL_BYTES,
        )?;
        self.stamp = stamp;
        Ok(SealedJournal { sealed, stamp })
    }

    /// Last local version sealed or authenticated by this client.
    /// A newly sealed version may still be uncommitted. Read the protected
    /// slot to resolve an uncertain commit.
    #[must_use]
    pub fn journal_stamp(&self) -> Option<JournalStamp> {
        (self.stamp.generation > 0).then_some(self.stamp)
    }

    /// Last authenticated coordinator head, for separate checkpoint storage.
    #[must_use]
    pub const fn checkpoint(&self) -> Option<Checkpoint> {
        self.checkpoint
    }

    /// Iterate over durable, unconfirmed edits for explicit recovery review.
    pub fn pending_edits(&self) -> impl ExactSizeIterator<Item = &I> {
        self.state.pending.iter()
    }

    /// Offer this device's confirmed edits after the verified common checkpoint, then
    /// its unconfirmed edits. Preview conflicts before applying the selection.
    pub fn recovery_edits(&self, common: RecoveryPoint) -> impl Iterator<Item = &I> {
        let revision = common.0.map_or(0, |head| head.revision);
        self.history
            .batches
            .iter()
            .filter(move |batch| batch.revision > revision)
            .flat_map(|batch| batch.edits.iter())
            .chain(self.pending_edits())
    }

    /// Whether every recent edit after the restore point is still individually
    /// selectable. The full archived view remains available in either case.
    #[must_use]
    pub fn recovery_edits_complete(&self, common: RecoveryPoint) -> bool {
        self.history.omitted_through <= common.0.map_or(0, |head| head.revision)
    }

    /// Append one edit only if the resulting journal can be persisted.
    ///
    /// # Errors
    /// Refuses an oversize edit, invalid serialization, or a full sequence.
    pub fn queue(&mut self, intent: I) -> Result<(), Error> {
        if self.state.pending.len() == MAX_PENDING
            || end(self.state.first, self.state.pending.len() + 1).is_none()
        {
            return Err(Error::TooLarge);
        }
        self.state.pending.push_back(intent);
        if let Err(error) = check_size(&self.state) {
            self.state.pending.pop_back();
            return Err(error);
        }
        Ok(())
    }

    /// Accept a verified head and consume only its confirmed edits. A missing
    /// or contradictory parent stops further saves until explicit recovery.
    /// A device opening its first snapshot must use `accept_initial_from`.
    ///
    /// # Errors
    /// Refuses a first snapshot without a checkpoint and any unauthenticated,
    /// contradictory, or unwritable head.
    /// Replacing a retired writer also requires fresh random bytes.
    pub fn accept<T: DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        envelope: Option<Envelope>,
    ) -> Result<(), Error> {
        if self.state.pause != Pause::None {
            return Err(Error::RecoveryRequired);
        }
        if self.checkpoint.is_none() && envelope.is_some() {
            return Err(Error::TrustedCheckpointRequired);
        }
        let result = self.accept_inner::<T>(key, envelope, self.checkpoint);
        if result == Err(Error::Rollback) {
            self.state.pause = Pause::CoordinatorRestore;
        } else if result == Err(Error::ReceiptRetired) {
            self.state.pause = Pause::PreserveHistory;
        }
        result
    }

    /// Open the first coordinator snapshot using a checkpoint obtained through
    /// an authenticated handoff from a trusted device. The adapter must supply
    /// it through QR unlock or the recovery-key path, independent of the
    /// snapshot. Initial account creation can supply its locally sealed root.
    ///
    /// # Errors
    /// Refuses an established or paused writer, a missing or invalid snapshot,
    /// or one that cannot prove its connection to the trusted checkpoint.
    pub fn accept_initial_from<T: DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        envelope: Option<Envelope>,
        minimum: Checkpoint,
    ) -> Result<(), Error> {
        if self.checkpoint.is_some() {
            return Err(Error::Invalid);
        }
        if self.state.pause != Pause::None {
            return Err(Error::RecoveryRequired);
        }
        self.accept_inner::<T>(key, envelope, Some(minimum))
    }

    /// Verify the proposed head before replacing any local checkpoint or edit.
    fn accept_inner<T: DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        envelope: Option<Envelope>,
        minimum: Option<Checkpoint>,
    ) -> Result<(), Error> {
        let Some(envelope) = envelope else {
            return verify_progress::<T>(minimum, None);
        };
        let head = open_document::<T>(key, &envelope)?;
        verify_progress(minimum, Some(&head))?;
        let (checkpoint, document) = head;
        let writer = self.state.writer;
        let receipt = document.receipts.get(&writer);
        let reached_attempt = self
            .state
            .attempt
            .filter(|revision| *revision <= checkpoint.revision);
        if receipt.is_none()
            && reached_attempt.is_some_and(|attempt| attempt <= document.retired_through)
        {
            return Err(Error::ReceiptRetired);
        }
        let (writer, first, consumed) = if let Some(receipt) = receipt {
            let next = receipt.through + 1;
            let end = end(self.state.first, self.state.pending.len()).ok_or(Error::Invalid)?;
            if !(self.state.first..=end).contains(&next) {
                return Err(Error::Rollback);
            }
            let consumed = usize::try_from(next - self.state.first).map_err(|_| Error::Invalid)?;
            (writer, next, consumed)
        } else if self.state.first > 1 {
            // A retired writer's confirmed sequence is gone. Its remaining
            // edits can get a new identity once we know none were applied.
            (new_writer()?, 1, 0)
        } else {
            (writer, 1, 0)
        };
        let attempt = self
            .state
            .attempt
            .filter(|revision| *revision > checkpoint.revision);
        let size = check_size(&Journal {
            head: Some(&envelope),
            writer,
            first,
            pending: Pending {
                edits: &self.state.pending,
                consumed,
                limit: usize::MAX,
            },
            attempt,
            pause: Pause::None,
        });
        if size == Err(Error::TooLarge) {
            self.state.pause = Pause::PreserveHistory;
        }
        size?;
        if let Some(receipt) = receipt.filter(|_| consumed != 0) {
            let batch = Confirmed {
                revision: receipt.revision,
                edits: Pending {
                    edits: &self.state.pending,
                    consumed: 0,
                    limit: consumed,
                },
                bytes: 0,
            };
            let bytes = measure_size(&batch)? + 1;
            let edits = self.state.pending.drain(..consumed).collect();
            self.history.record(receipt.revision, edits, bytes);
        }
        self.state.first = first;
        self.state.writer = writer;
        self.state.attempt = attempt;
        self.state.head = Some(envelope);
        self.checkpoint = Some(checkpoint);
        Ok(())
    }

    /// Open the cached layout and reapply local intents with no network.
    ///
    /// # Errors
    /// Refuses invalid data or an edit the layout reducer could not apply.
    pub fn offline<T: Default + DeserializeOwned>(
        &self,
        key: &WorkspaceKey<'_>,
        apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<T, Error> {
        self.rebase(key, apply).map(|document| document.layout)
    }

    /// Prepare the next save and record its possible commit revision. Persist
    /// the updated journal before transmission. An ACK alone consumes no edits.
    /// If the snapshot is too large, keep the pending edits and pause saves.
    /// Use `recover` to archive the journal and requeue only the selected edits.
    ///
    /// # Errors
    /// Refuses invalid data, an oversized result, or a writer awaiting recovery.
    /// Also returns an error if the snapshot cannot be sealed.
    pub fn prepare<T: Default + Serialize + DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<Option<Envelope>, Error> {
        if self.state.pause != Pause::None {
            return Err(Error::RecoveryRequired);
        }
        if self.state.pending.is_empty() {
            return Ok(None);
        }
        let revision = super::next_revision(self.checkpoint)?;
        let mut document = self.rebase(key, apply)?;
        if let Some(parent) = self.checkpoint {
            if document.ancestry.len() == MAX_ANCESTORS {
                document.ancestry.pop_front();
            }
            document.ancestry.push_back(parent);
        }
        let through = end(self.state.first, self.state.pending.len()).ok_or(Error::Invalid)? - 1;
        record_receipt(
            &mut document,
            self.state.writer,
            Receipt { through, revision },
        );
        let plaintext = match bounded_record(&document, MAX_WORKSPACE_BYTES) {
            Err(Error::TooLarge) => {
                self.state.pause = Pause::PreserveHistory;
                return Err(Error::TooLarge);
            }
            result => result?,
        };
        let envelope = key.seal(self.checkpoint, &plaintext)?;
        let previous = self.state.attempt.replace(revision);
        if let Err(error) = check_size(&self.state) {
            self.state.attempt = previous;
            if error == Error::TooLarge {
                self.state.pause = Pause::PreserveHistory;
            }
            return Err(error);
        }
        Ok(Some(envelope))
    }

    /// Recover after a receipt or size refusal while preserving proven history.
    ///
    /// # Errors
    /// Refuses an unsolicited reset or unauthenticated coordinator state.
    /// Also fails if the operating system cannot supply fresh random bytes.
    pub fn recover<T: Default + DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        coordinator: Option<Envelope>,
        view: RestoreView,
        apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<Recovery<I, T>, Error> {
        if self.state.pause != Pause::PreserveHistory {
            return Err(Error::Invalid);
        }
        self.recover_inner(key, coordinator, view, self.checkpoint, apply)
    }

    /// Open a trusted first snapshot after a size refusal and archive the queued edits.
    /// Supply the same independently trusted checkpoint required by `accept_initial_from`.
    ///
    /// # Errors
    /// Refuses an established or unpaused writer, an invalid snapshot, a
    /// snapshot without proof of descent, or a journal that cannot be sealed.
    pub fn recover_initial_from<T: Default + DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        coordinator: Envelope,
        minimum: Checkpoint,
    ) -> Result<Recovery<I, T>, Error> {
        if self.checkpoint.is_some() || self.state.pause != Pause::PreserveHistory {
            return Err(Error::Invalid);
        }
        self.recover_inner(
            key,
            Some(coordinator),
            RestoreView::Coordinator,
            Some(minimum),
            |_, _| Ok(()),
        )
    }

    /// Adopt a restored coordinator only after explicit approval of the history change.
    ///
    /// # Errors
    /// Refuses if saves are running or the coordinator state is invalid.
    /// Explicit approval also permits restore while a receipt or size refusal pauses saves.
    pub fn recover_restored<T: Default + DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        coordinator: Option<Envelope>,
        view: RestoreView,
        apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<Recovery<I, T>, Error> {
        if self.state.pause == Pause::None {
            return Err(Error::Invalid);
        }
        self.recover_inner(key, coordinator, view, None, apply)
    }

    /// Seal the archive and create a clean writer at the approved recovery head.
    fn recover_inner<T: Default + DeserializeOwned>(
        &mut self,
        key: &WorkspaceKey<'_>,
        coordinator: Option<Envelope>,
        view: RestoreView,
        minimum: Option<Checkpoint>,
        apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<Recovery<I, T>, Error> {
        if self.checkpoint.is_none() && minimum.is_none() && coordinator.is_some() {
            return Err(Error::TrustedCheckpointRequired);
        }
        let local = self
            .state
            .head
            .as_ref()
            .map(|head| open_document::<IgnoredAny>(key, head))
            .transpose()?;
        let remote = coordinator
            .as_ref()
            .map(|head| open_document::<IgnoredAny>(key, head))
            .transpose()?;
        verify_progress(minimum, remote.as_ref())?;
        let common = RecoveryPoint(common_checkpoint(local.as_ref(), remote.as_ref()));
        let mut current = Self::new()?;
        // The snapshot proved descent from an independent checkpoint or an
        // established device explicitly approved the coordinator restore.
        current.accept_inner::<T>(key, coordinator, None)?;
        let initial_view = match view {
            RestoreView::Coordinator => current.offline(key, apply)?,
            RestoreView::Local => self.offline(key, apply)?,
        };
        Ok(Recovery {
            current,
            archived_journal: self.journal(key)?,
            archived_checkpoint: self.checkpoint,
            initial_view,
            common,
        })
    }

    /// Apply caller-owned edits to the last authenticated layout.
    fn rebase<T: Default + DeserializeOwned>(
        &self,
        key: &WorkspaceKey<'_>,
        mut apply: impl FnMut(&mut T, &I) -> Result<(), Error>,
    ) -> Result<Document<T>, Error> {
        let mut document = if let Some(head) = &self.state.head {
            open_document(key, head)?.1
        } else {
            Document {
                layout: T::default(),
                receipts: BTreeMap::new(),
                retired_through: 0,
                ancestry: Bounded(VecDeque::new()),
            }
        };
        for intent in &*self.state.pending {
            apply(&mut document.layout, intent)?;
        }
        Ok(document)
    }
}

/// Serialize a record into a wiped buffer with a hard byte limit.
fn bounded_record(value: &impl Serialize, limit: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut output = BoundedRecord {
        bytes: Zeroizing::new(Vec::new()),
        limit,
        overflow: false,
    };
    serde_cbor_2::to_writer(&mut output, value).map_err(|_| {
        if output.overflow {
            Error::TooLarge
        } else {
            Error::Invalid
        }
    })?;
    Ok(output.bytes)
}

/// Decode using the plaintext slice itself as scratch, then wipe it on either result.
fn parse_record<T: DeserializeOwned>(plaintext: &mut [u8]) -> Result<T, Error> {
    let result = serde_cbor_2::de::from_mut_slice(plaintext).map_err(|_| Error::Invalid);
    plaintext.zeroize();
    result
}

/// Confirm that the exact journal representation fits before mutating durable state.
fn check_size(state: &impl Serialize) -> Result<(), Error> {
    measure_size(state).map(|_| ())
}

/// Measure the serialized size without retaining another copy of the record.
fn measure_size(state: &impl Serialize) -> Result<usize, Error> {
    let mut size = JournalSize::default();
    serde_cbor_2::to_writer(&mut size, state).map_err(|_| {
        if size.0 > MAX_CACHE_BYTES {
            Error::TooLarge
        } else {
            Error::Invalid
        }
    })?;
    Ok(size.0)
}

/// Retire the least recently written receipt. Its revision remains a durable
/// ambiguity boundary for a delayed sender with an outstanding write.
fn record_receipt<T>(document: &mut Document<T>, writer: WriterId, receipt: Receipt) {
    if document.receipts.len() == MAX_WRITERS
        && !document.receipts.contains_key(&writer)
        && let Some((&oldest, retired)) = document
            .receipts
            .iter()
            .min_by_key(|(_, item)| item.revision)
    {
        document.retired_through = document.retired_through.max(retired.revision);
        document.receipts.remove(&oldest);
    }
    document.receipts.insert(writer, receipt);
}

/// The exclusive upper end of a contiguous local intent sequence.
fn end(first: u64, len: usize) -> Option<u64> {
    first
        .checked_add(u64::try_from(len).ok()?)
        .filter(|end| *end <= MAX_REVISION + 1)
}

/// Authenticate the layout, then validate its receipt and ancestry metadata.
fn open_document<T: DeserializeOwned>(
    key: &WorkspaceKey<'_>,
    envelope: &Envelope,
) -> Result<(Checkpoint, Document<T>), Error> {
    let (id, mut plaintext) = key.open(envelope)?;
    let document: Document<T> = parse_record(&mut plaintext)?;
    let revision = id.revision;
    let count = u64::try_from(document.ancestry.len()).map_err(|_| Error::Invalid)?;
    if document.receipts.len() > MAX_WRITERS
        || document.retired_through > revision
        || document.ancestry.len() > MAX_ANCESTORS
        || count >= revision
        || document.ancestry.back().copied() != envelope.parent()
        || (revision - count..revision)
            .zip(document.ancestry.iter())
            .any(|(r, id)| id.revision != r)
        || document.receipts.values().any(|r| {
            !(1..=MAX_REVISION).contains(&r.through) || !(1..=revision).contains(&r.revision)
        })
    {
        return Err(Error::Invalid);
    }
    Ok((id, document))
}

/// Accept the same checkpoint or a head that carries its exact identity.
fn verify_progress<T>(
    minimum: Option<Checkpoint>,
    received: Option<&(Checkpoint, Document<T>)>,
) -> Result<(), Error> {
    let Some(minimum) = minimum else {
        return Ok(());
    };
    let (head, document) = received.ok_or(Error::Rollback)?;
    if *head != minimum && !document.ancestry.contains(&minimum) {
        return Err(Error::Rollback);
    }
    Ok(())
}

/// Find the newest exact checkpoint on both authenticated branches.
fn common_checkpoint(
    local: Option<&(Checkpoint, Document<IgnoredAny>)>,
    remote: Option<&(Checkpoint, Document<IgnoredAny>)>,
) -> Option<Checkpoint> {
    let (local, old) = local?;
    let (remote, restored) = remote?;
    std::iter::once(remote)
        .chain(restored.ancestry.iter().rev())
        .find(|candidate| *candidate == local || old.ancestry.contains(candidate))
        .copied()
}

/// Check the account binding, journal restore, rollback and pending edit receipts.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::unlock::AccountDek;

    /// A deliberately non-idempotent append detects duplicate intent application.
    const APPEND: fn(&mut Vec<u32>, &u32) -> Result<(), Error> = |layout, intent| {
        if *intent == 0 {
            return Err(Error::Edit);
        }
        layout.push(*intent);
        Ok(())
    };

    /// Supply the locally held checkpoint for a fixture's first snapshot.
    fn open_trusted<T: DeserializeOwned, I: Serialize + DeserializeOwned>(
        writer: &mut Sync<I>,
        key: &WorkspaceKey<'_>,
        envelope: Envelope,
    ) {
        let checkpoint = envelope.checkpoint().unwrap();
        writer
            .accept_initial_from::<T>(key, Some(envelope), checkpoint)
            .unwrap();
    }

    /// Make the known root for a test account before any device starts editing.
    fn empty_root(key: &WorkspaceKey<'_>) -> Envelope {
        let doc = Document {
            layout: Vec::<u32>::new(),
            receipts: BTreeMap::new(),
            retired_through: 0,
            ancestry: Bounded(VecDeque::new()),
        };
        key.seal(None, &serde_cbor_2::to_vec(&doc).unwrap())
            .unwrap()
    }

    /// Recover a lost save reply through another writer's newer receipt.
    #[test]
    fn offline_restart_and_conflict_merge_keep_each_intent_once() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut a = Sync::new().unwrap();
        let mut b = Sync::new().unwrap();
        let root = empty_root(&key);
        open_trusted::<Vec<u32>, _>(&mut a, &key, root.clone());
        open_trusted::<Vec<u32>, _>(&mut b, &key, root);
        a.queue(1).unwrap();
        let a1 = a.prepare(&key, APPEND).unwrap().unwrap();
        let journal = a.journal(&key).unwrap();
        let mut a: Sync<u32> =
            Sync::restore(&key, &journal.sealed, a.checkpoint(), Some(journal.stamp)).unwrap();

        b.queue(2).unwrap();
        let b1 = b.prepare(&key, APPEND).unwrap().unwrap();
        assert_eq!(b1.parent(), a1.parent());
        b.accept::<Vec<u32>>(&key, Some(a1)).unwrap();
        let b2 = b.prepare(&key, APPEND).unwrap().unwrap();
        // A was offline and missed its own save confirmation and the first head.
        a.accept::<Vec<u32>>(&key, Some(b2.clone())).unwrap();
        assert_eq!(a.offline(&key, APPEND).unwrap(), [1, 2]);
        assert!(a.prepare(&key, APPEND).unwrap().is_none());

        let minimum = a.checkpoint();
        a.queue(3).unwrap();
        let journal = a.journal(&key).unwrap();
        let mut restarted: Sync<u32> =
            Sync::restore(&key, &journal.sealed, minimum, Some(journal.stamp)).unwrap();
        assert_eq!(restarted.offline(&key, APPEND).unwrap(), [1, 2, 3]);
        assert_eq!(
            restarted.prepare(&key, APPEND).unwrap().unwrap().parent(),
            Some(b2.checkpoint().unwrap())
        );
    }

    /// Require an independently trusted checkpoint on a fresh device, even after a pause.
    #[test]
    fn first_snapshot_requires_an_independently_trusted_checkpoint() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let root = empty_root(&key);
        let trusted = root.checkpoint().unwrap();
        let mut enrolled = Sync::new().unwrap();
        open_trusted::<Vec<u32>, _>(&mut enrolled, &key, root.clone());
        enrolled.queue(1).unwrap();
        let next = enrolled.prepare(&key, APPEND).unwrap().unwrap();
        let mut fresh = Sync::new().unwrap();
        fresh.queue(2).unwrap();
        assert_eq!(
            fresh.accept::<Vec<u32>>(&key, Some(root.clone())),
            Err(Error::TrustedCheckpointRequired)
        );
        assert_eq!(fresh.checkpoint(), None);
        assert_eq!(
            fresh.accept_initial_from::<Vec<u32>>(&key, Some(root), next.checkpoint().unwrap()),
            Err(Error::Rollback)
        );
        fresh.state.pause = Pause::PreserveHistory;
        assert!(matches!(
            fresh.recover(&key, Some(next.clone()), DEFAULT_RESTORE_VIEW, APPEND),
            Err(Error::TrustedCheckpointRequired)
        ));
        assert!(matches!(
            fresh.recover_restored(&key, Some(next.clone()), DEFAULT_RESTORE_VIEW, APPEND),
            Err(Error::TrustedCheckpointRequired)
        ));
        fresh.state.pause = Pause::None;
        fresh
            .accept_initial_from::<Vec<u32>>(&key, Some(next.clone()), trusted)
            .unwrap();
        assert_eq!(fresh.checkpoint(), Some(next.checkpoint().unwrap()));
        assert_eq!(fresh.offline(&key, APPEND).unwrap(), [1, 2]);
    }

    /// Open a trusted 40 KiB first snapshot without losing a queued 100 KiB edit.
    #[test]
    fn trusted_first_snapshot_recovers_after_a_size_refusal() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let doc = Document {
            layout: "r".repeat(40 * 1024),
            receipts: BTreeMap::new(),
            retired_through: 0,
            ancestry: Bounded(VecDeque::new()),
        };
        let envelope = key
            .seal(None, &serde_cbor_2::to_vec(&doc).unwrap())
            .unwrap();
        let trusted = envelope.checkpoint().unwrap();
        let fork = key
            .seal(None, &serde_cbor_2::to_vec(&doc).unwrap())
            .unwrap();
        let mut writer = Sync::new().unwrap();
        let queued = "q".repeat(100 * 1024);
        writer.queue(queued.clone()).unwrap();
        assert_eq!(
            writer.accept_initial_from::<String>(&key, Some(envelope.clone()), trusted),
            Err(Error::TooLarge)
        );
        assert_eq!(
            writer.accept_initial_from::<String>(&key, Some(envelope.clone()), trusted),
            Err(Error::RecoveryRequired)
        );
        assert!(matches!(
            writer.recover_initial_from::<String>(&key, fork, trusted),
            Err(Error::Rollback)
        ));
        assert_eq!(writer.checkpoint(), None);
        let recovered = writer
            .recover_initial_from::<String>(&key, envelope, trusted)
            .unwrap();
        assert_eq!(recovered.initial_view, doc.layout);
        assert_eq!(recovered.current.checkpoint(), Some(trusted));
        assert_eq!(recovered.current.pending_edits().len(), 0);
        let archive = Sync::<String>::restore(
            &key,
            &recovered.archived_journal.sealed,
            recovered.archived_checkpoint,
            Some(recovered.archived_journal.stamp),
        )
        .unwrap();
        assert_eq!(
            archive.recovery_edits(recovered.common).collect::<Vec<_>>(),
            [&queued]
        );
    }

    /// Reject stale or forked authenticated heads, including a missing head.
    #[test]
    fn local_checkpoint_rejects_a_replayed_or_forked_snapshot() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut a = Sync::new().unwrap();
        let mut b = Sync::new().unwrap();
        a.queue(1).unwrap();
        b.queue(2).unwrap();
        let b1 = b.prepare(&key, APPEND).unwrap().unwrap();
        let a1 = a.prepare(&key, APPEND).unwrap().unwrap();
        let mut bootstrap = Sync::<u32>::new().unwrap();
        let trusted = a1.checkpoint().unwrap();
        assert_eq!(
            bootstrap.accept_initial_from::<Vec<u32>>(&key, Some(b1.clone()), trusted),
            Err(Error::Rollback)
        );
        bootstrap
            .accept_initial_from::<Vec<u32>>(&key, Some(a1.clone()), trusted)
            .unwrap();
        open_trusted::<Vec<u32>, _>(&mut a, &key, a1.clone());
        let old_journal = a.journal(&key).unwrap();
        let mut missing: Sync<u32> = Sync::restore(
            &key,
            &old_journal.sealed,
            a.checkpoint(),
            Some(old_journal.stamp),
        )
        .unwrap();
        assert_eq!(missing.accept::<Vec<u32>>(&key, None), Err(Error::Rollback));
        let mut forked: Sync<u32> = Sync::restore(
            &key,
            &old_journal.sealed,
            a.checkpoint(),
            Some(old_journal.stamp),
        )
        .unwrap();
        assert_eq!(
            forked.accept::<Vec<u32>>(&key, Some(b1.clone())),
            Err(Error::Rollback)
        );

        open_trusted::<Vec<u32>, _>(&mut b, &key, b1);
        b.queue(3).unwrap();
        let b2 = b.prepare(&key, APPEND).unwrap().unwrap();
        let mut forked: Sync<u32> = Sync::restore(
            &key,
            &old_journal.sealed,
            a.checkpoint(),
            Some(old_journal.stamp),
        )
        .unwrap();
        assert_eq!(
            forked.accept::<Vec<u32>>(&key, Some(b2)),
            Err(Error::Rollback)
        );
        a.queue(4).unwrap();
        let a2 = a.prepare(&key, APPEND).unwrap().unwrap();
        a.accept::<Vec<u32>>(&key, Some(a2)).unwrap();
        assert_eq!(a.accept::<Vec<u32>>(&key, Some(a1)), Err(Error::Rollback));
        assert!(matches!(
            Sync::<u32>::restore(
                &key,
                &old_journal.sealed,
                a.checkpoint(),
                Some(old_journal.stamp)
            ),
            Err(Error::Rollback)
        ));
    }

    /// Closing old writers must not fill the workspace or replay a delayed edit.
    #[test]
    fn retired_writers_make_room_and_ambiguous_retries_keep_the_journal() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut delayed = Sync::new().unwrap();
        open_trusted::<Vec<u32>, _>(&mut delayed, &key, empty_root(&key));
        delayed.queue(1).unwrap();
        let mut head = delayed.prepare(&key, APPEND).unwrap().unwrap();
        let journal = delayed.journal(&key).unwrap();
        // Model a retired receipt while the last trusted checkpoint is still
        // in range. The long run below separately checks actual eviction.
        let (first, mut retired) = open_document::<Vec<u32>>(&key, &head).unwrap();
        retired.receipts.remove(&delayed.state.writer);
        retired.retired_through = first.revision;
        retired.ancestry.push_back(first);
        let retired = key
            .seal(Some(first), &serde_cbor_2::to_vec(&retired).unwrap())
            .unwrap();
        let mut returning: Sync<u32> =
            Sync::restore(&key, &journal.sealed, None, Some(journal.stamp)).unwrap();
        returning
            .accept::<Vec<u32>>(&key, Some(head.clone()))
            .unwrap();
        for intent in 2..=140 {
            let mut writer = Sync::new().unwrap();
            open_trusted::<Vec<u32>, _>(&mut writer, &key, head);
            writer.queue(intent).unwrap();
            head = writer.prepare(&key, APPEND).unwrap().unwrap();
            if intent % 32 == 0 {
                returning
                    .accept::<Vec<u32>>(&key, Some(head.clone()))
                    .unwrap();
            }
        }

        let mut delayed: Sync<u32> =
            Sync::restore(&key, &journal.sealed, None, Some(journal.stamp)).unwrap();
        let (_, final_doc) = open_document::<IgnoredAny>(&key, &head).unwrap();
        assert!(!final_doc.receipts.contains_key(&delayed.state.writer));
        assert!(final_doc.retired_through >= first.revision);
        assert_eq!(
            delayed.accept::<Vec<u32>>(&key, Some(retired.clone())),
            Err(Error::ReceiptRetired)
        );
        assert!(matches!(
            delayed.prepare(&key, APPEND),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(delayed.offline(&key, APPEND).unwrap(), [1]);
        let recovered = delayed
            .recover(&key, Some(retired), DEFAULT_RESTORE_VIEW, APPEND)
            .unwrap();
        assert_eq!(recovered.initial_view, [1]);
        let approved = delayed
            .recover_restored(&key, None, DEFAULT_RESTORE_VIEW, APPEND)
            .unwrap();
        assert_eq!(approved.initial_view, Vec::<u32>::new());
        assert_eq!(
            delayed
                .recovery_edits(approved.common)
                .copied()
                .collect::<Vec<_>>(),
            [1],
        );

        // This returning writer already saw its own receipt, so it can continue.
        returning.accept::<Vec<u32>>(&key, Some(head)).unwrap();
        returning.queue(141).unwrap();
        let head = returning.prepare(&key, APPEND).unwrap().unwrap();
        returning.accept::<Vec<u32>>(&key, Some(head)).unwrap();
        assert_eq!(
            returning.offline(&key, APPEND).unwrap(),
            (1..=141).collect::<Vec<_>>()
        );
    }

    /// An older coordinator cannot make the client retry its missing parent.
    #[test]
    fn restored_coordinator_opens_with_the_old_journal_available_for_recovery() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut writer = Sync::new().unwrap();
        writer.queue(1).unwrap();
        let backup = writer.prepare(&key, APPEND).unwrap().unwrap();
        open_trusted::<Vec<u32>, _>(&mut writer, &key, backup.clone());
        writer.queue(2).unwrap();
        let second = writer.prepare(&key, APPEND).unwrap().unwrap();
        writer.accept::<Vec<u32>>(&key, Some(second)).unwrap();
        writer.queue(3).unwrap();
        assert_eq!(
            writer.accept::<Vec<u32>>(&key, Some(backup.clone())),
            Err(Error::Rollback)
        );
        let journal = writer.journal(&key).unwrap();
        let mut restored: Sync<u32> = Sync::restore(
            &key,
            &journal.sealed,
            writer.checkpoint(),
            Some(journal.stamp),
        )
        .unwrap();
        assert!(matches!(
            restored.prepare(&key, APPEND),
            Err(Error::RecoveryRequired)
        ));

        let mut recovery = restored
            .recover_restored(&key, Some(backup.clone()), DEFAULT_RESTORE_VIEW, APPEND)
            .unwrap();
        assert_eq!(recovery.initial_view, [1]);
        let archived: Sync<u32> = Sync::restore(
            &key,
            &recovery.archived_journal.sealed,
            recovery.archived_checkpoint,
            Some(recovery.archived_journal.stamp),
        )
        .unwrap();
        assert_eq!(archived.offline(&key, APPEND).unwrap(), [1, 2, 3]);
        let checkpoint = recovery.common;
        assert_eq!(archived.pending_edits().copied().collect::<Vec<_>>(), [3]);
        assert!(archived.recovery_edits_complete(checkpoint));
        assert_eq!(
            archived
                .recovery_edits(checkpoint)
                .copied()
                .collect::<Vec<_>>(),
            [2, 3]
        );

        recovery.current.queue(4).unwrap();
        let next = recovery.current.prepare(&key, APPEND).unwrap().unwrap();
        assert_eq!(next.parent(), Some(backup.checkpoint().unwrap()));
    }

    /// A restored branch can advance beyond the saved device before it reconnects.
    #[test]
    fn advanced_restored_branch_still_requires_recovery() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut local = Sync::new().unwrap();
        local.queue(1).unwrap();
        let backup = local.prepare(&key, APPEND).unwrap().unwrap();
        open_trusted::<Vec<u32>, _>(&mut local, &key, backup.clone());
        local.queue(2).unwrap();
        let local_head = local.prepare(&key, APPEND).unwrap().unwrap();
        local.accept::<Vec<u32>>(&key, Some(local_head)).unwrap();
        local.queue(3).unwrap();

        let mut other = Sync::new().unwrap();
        open_trusted::<Vec<u32>, _>(&mut other, &key, backup);
        let mut latest = None;
        for intent in 4..=6 {
            other.queue(intent).unwrap();
            let head = other.prepare(&key, APPEND).unwrap().unwrap();
            other.accept::<Vec<u32>>(&key, Some(head.clone())).unwrap();
            latest = Some(head);
        }
        assert_eq!(
            local.accept::<Vec<u32>>(&key, latest.clone()),
            Err(Error::Rollback)
        );
        let recovered = local
            .recover_restored(&key, latest, DEFAULT_RESTORE_VIEW, APPEND)
            .unwrap();
        assert_eq!(recovered.initial_view, [1, 4, 5, 6]);
        assert_eq!(
            local
                .recovery_edits(recovered.common)
                .copied()
                .collect::<Vec<_>>(),
            [2, 3],
        );
    }

    /// Preserve the last readable journal when an edit or incoming head exceeds its capacity.
    #[test]
    fn size_refusal_preserves_pending_edits_and_the_checkpoint() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut writer = Sync::new().unwrap();
        let initial = Document {
            layout: "",
            receipts: BTreeMap::new(),
            retired_through: 0,
            ancestry: Bounded(VecDeque::new()),
        };
        let initial = key
            .seal(None, &serde_cbor_2::to_vec(&initial).unwrap())
            .unwrap();
        let stale = initial.checkpoint().unwrap();
        open_trusted::<String, _>(&mut writer, &key, initial);
        writer.queue("q".repeat(100 * 1024)).unwrap();
        let last = writer.journal(&key).unwrap();
        assert_eq!(
            writer.queue("x".repeat(MAX_CACHE_BYTES)),
            Err(Error::TooLarge)
        );
        let remote = Document {
            layout: "r".repeat(40 * 1024),
            receipts: BTreeMap::new(),
            retired_through: 0,
            ancestry: Bounded(VecDeque::from([stale])),
        };
        let envelope = key
            .seal(Some(stale), &serde_cbor_2::to_vec(&remote).unwrap())
            .unwrap();
        assert_eq!(
            writer.accept::<String>(&key, Some(envelope.clone())),
            Err(Error::TooLarge)
        );
        let prior: Sync<String> =
            Sync::restore(&key, &last.sealed, Some(stale), Some(last.stamp)).unwrap();
        assert_eq!(writer.checkpoint(), prior.checkpoint());
        assert_eq!(writer.state.pending.0, prior.state.pending.0);
        assert!(writer.journal(&key).is_ok());
        let apply = |layout: &mut String, edit: &String| {
            layout.push_str(edit);
            Ok(())
        };
        assert!(matches!(
            writer.prepare(&key, apply),
            Err(Error::RecoveryRequired)
        ));
        let recovered = writer
            .recover(&key, Some(envelope), DEFAULT_RESTORE_VIEW, apply)
            .unwrap();
        assert_eq!(recovered.initial_view, remote.layout);
        assert_eq!(recovered.common.0, Some(stale));
        let archive = Sync::<String>::restore(
            &key,
            &recovered.archived_journal.sealed,
            recovered.archived_checkpoint,
            Some(recovered.archived_journal.stamp),
        )
        .unwrap();
        assert_eq!(
            archive
                .recovery_edits(recovered.common)
                .next()
                .unwrap()
                .len(),
            100 * 1024
        );
    }

    /// An oversize outgoing layout stays recoverable without sending a stale write.
    #[test]
    fn oversized_snapshot_can_archive_and_replace_its_pending_edit() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let apply = |view: &mut String, edit: &String| {
            view.push_str(edit);
            Ok(())
        };
        let mut writer = Sync::new().unwrap();
        writer.queue("initial".to_owned()).unwrap();
        let older = writer.prepare(&key, apply).unwrap().unwrap();
        open_trusted::<String, _>(&mut writer, &key, older.clone());
        writer.queue(String::new()).unwrap();
        let head = writer.prepare(&key, apply).unwrap().unwrap();
        writer.accept::<String>(&key, Some(head.clone())).unwrap();
        writer.queue("x".repeat(MAX_WORKSPACE_BYTES)).unwrap();
        assert!(matches!(writer.prepare(&key, apply), Err(Error::TooLarge)));
        let saved = writer.journal(&key).unwrap();
        let mut restored =
            Sync::restore(&key, &saved.sealed, writer.checkpoint(), Some(saved.stamp)).unwrap();
        assert!(matches!(
            restored.prepare(&key, apply),
            Err(Error::RecoveryRequired)
        ));
        assert!(matches!(
            restored.recover(&key, None, DEFAULT_RESTORE_VIEW, apply),
            Err(Error::Rollback)
        ));
        assert!(matches!(
            restored.recover(&key, Some(older), DEFAULT_RESTORE_VIEW, apply),
            Err(Error::Rollback)
        ));
        let from_empty = restored
            .recover_restored(&key, None, DEFAULT_RESTORE_VIEW, apply)
            .unwrap();
        assert_eq!(from_empty.initial_view, "");
        assert_eq!(
            restored
                .recovery_edits(from_empty.common)
                .last()
                .unwrap()
                .len(),
            MAX_WORKSPACE_BYTES
        );
        let mut recovery = restored
            .recover(&key, Some(head), DEFAULT_RESTORE_VIEW, apply)
            .unwrap();
        assert_eq!(recovery.initial_view, "initial");
        let archive = Sync::<String>::restore(
            &key,
            &recovery.archived_journal.sealed,
            recovery.archived_checkpoint,
            Some(recovery.archived_journal.stamp),
        )
        .unwrap();
        assert_eq!(
            archive.pending_edits().next().unwrap().len(),
            MAX_WORKSPACE_BYTES
        );
        recovery.current.queue(" revised".to_owned()).unwrap();
        assert!(recovery.current.prepare(&key, apply).unwrap().is_some());
    }

    /// Preserve edits when the send attempt metadata alone tips a journal over capacity.
    #[test]
    fn attempt_metadata_over_capacity_preserves_the_pending_edit_for_recovery() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let apply = |_: &mut u32, _: &String| Ok(());
        let mut writer = Sync::new().unwrap();
        let mut head = None;
        for revision in 1..=24 {
            writer.queue(String::new()).unwrap();
            head = writer.prepare(&key, apply).unwrap();
            if revision == 1 {
                open_trusted::<u32, _>(&mut writer, &key, head.clone().unwrap());
            } else {
                writer.accept::<u32>(&key, head.clone()).unwrap();
            }
        }
        // A string of this size has a five-byte CBOR header. Revision 25 needs
        // two bytes, one more than the absent attempt in the original journal.
        let room = MAX_CACHE_BYTES - measure_size(&writer.state).unwrap() - 5;
        writer.queue("x".repeat(room)).unwrap();
        assert_eq!(measure_size(&writer.state), Ok(MAX_CACHE_BYTES));
        assert!(matches!(writer.prepare(&key, apply), Err(Error::TooLarge)));
        assert_eq!(writer.state.attempt, None);
        let recovery = writer
            .recover(&key, head, DEFAULT_RESTORE_VIEW, apply)
            .unwrap();
        let archive = Sync::<String>::restore(
            &key,
            &recovery.archived_journal.sealed,
            recovery.archived_checkpoint,
            Some(recovery.archived_journal.stamp),
        )
        .unwrap();
        assert_eq!(archive.pending_edits().next().unwrap().len(), room);
    }

    /// Fragmented text is reassembled in the input and wiped on success or error.
    #[test]
    fn record_parser_wipes_its_in_place_scratch_on_success_and_error() {
        let fragmented = [0x7f, 0x62, b'\\', b'"', 0x61, b'\n', 0xff];
        let mut valid = fragmented;
        assert_eq!(parse_record::<String>(&mut valid).unwrap(), "\\\"\n");
        assert_eq!(valid, [0; 7]);

        let mut trailing = [0; 8];
        trailing[..fragmented.len()].copy_from_slice(&fragmented);
        assert_eq!(parse_record::<String>(&mut trailing), Err(Error::Invalid));
        assert_eq!(trailing, [0; 8]);
    }

    /// Saving another edit at the same coordinator head must retire the old journal.
    #[test]
    fn rejects_an_older_journal_at_the_same_coordinator_head() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut writer = Sync::new().unwrap();
        writer.queue(1).unwrap();
        let head = writer.prepare(&key, APPEND).unwrap().unwrap();
        open_trusted::<Vec<u32>, _>(&mut writer, &key, head);
        writer.queue(2).unwrap();
        let older = writer.journal(&key).unwrap();
        writer.queue(3).unwrap();
        let latest = writer.journal(&key).unwrap();
        let current = Sync::<u32>::restore(
            &key,
            &latest.sealed,
            writer.checkpoint(),
            Some(latest.stamp),
        )
        .unwrap();
        assert_eq!(current.pending_edits().copied().collect::<Vec<_>>(), [2, 3]);
        assert!(matches!(
            Sync::<u32>::restore(&key, &older.sealed, writer.checkpoint(), Some(latest.stamp)),
            Err(Error::JournalReplaced)
        ));
        let unprotected =
            Sync::<u32>::restore_unprotected(&key, &older.sealed, writer.checkpoint()).unwrap();
        assert_eq!(
            unprotected.pending_edits().copied().collect::<Vec<_>>(),
            [2]
        );
    }

    /// A crash at any write boundary still selects the exact committed journal.
    #[test]
    fn protected_commit_selects_the_committed_journal_at_each_boundary() {
        /// A test adapter that can stop before a selected storage operation.
        struct Storage {
            /// Durable active file.
            active: String,
            /// Durable staged file.
            staged: Option<String>,
            /// Protected commit point.
            pin: JournalStamp,
            /// The operation about to fail, or zero to finish the commit.
            stop: u8,
        }
        impl JournalStorage for Storage {
            type Error = ();

            fn stage(&mut self, sealed: &str) -> Result<(), ()> {
                if self.stop == 1 {
                    return Err(());
                }
                self.staged = Some(sealed.to_owned());
                Ok(())
            }

            fn pin(&mut self, stamp: JournalStamp) -> Result<(), ()> {
                if self.stop == 2 {
                    return Err(());
                }
                self.pin = stamp;
                Ok(())
            }

            fn promote(&mut self) -> Result<(), ()> {
                if self.stop == 3 {
                    return Err(());
                }
                self.active = self.staged.take().unwrap();
                Ok(())
            }
        }
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut writer = Sync::new().unwrap();
        let older = writer.journal(&key).unwrap();
        writer.queue(4_u32).unwrap();
        let latest = writer.journal(&key).unwrap();
        for stop in 0..=3 {
            let mut storage = Storage {
                active: older.sealed.clone(),
                staged: None,
                pin: older.stamp,
                stop,
            };
            assert_eq!(latest.commit(&mut storage).is_ok(), stop == 0);
            let (current, source) = Sync::<u32>::restore_committed(
                &key,
                Some(&storage.active),
                storage.staged.as_deref(),
                None,
                Some(storage.pin),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                source,
                if stop == 3 {
                    JournalSource::Staged
                } else {
                    JournalSource::Active
                }
            );
            assert_eq!(current.journal_stamp(), Some(storage.pin));
            let expected: &[u32] = if stop == 0 || stop == 3 { &[4] } else { &[] };
            assert_eq!(
                current.pending_edits().copied().collect::<Vec<_>>(),
                expected
            );
            if stop == 3 {
                let oversized = "A".repeat(2 * MAX_ENCRYPTED_JOURNAL_BYTES);
                let (current, source) = Sync::<u32>::restore_committed(
                    &key,
                    Some(&oversized),
                    storage.staged.as_deref(),
                    None,
                    Some(storage.pin),
                )
                .unwrap()
                .unwrap();
                assert_eq!(source, JournalSource::Staged);
                assert_eq!(current.pending_edits().next(), Some(&4));
                assert!(matches!(
                    Sync::<u32>::restore_committed(
                        &key,
                        Some(&older.sealed),
                        Some("corrupt"),
                        None,
                        Some(storage.pin)
                    ),
                    Err(Error::JournalReplaced)
                ));
            }
        }
    }

    /// Losing a protected pin cannot turn a staged or active file into a first commit.
    #[test]
    fn missing_protected_pin_requires_both_files_absent() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut writer = Sync::<u32>::new().unwrap();
        let sealed = writer.journal(&key).unwrap().sealed;
        assert!(
            Sync::<u32>::restore_committed(&key, None, None, None, None)
                .unwrap()
                .is_none()
        );
        for (active, staged) in [(Some(sealed.as_str()), None), (None, Some(sealed.as_str()))] {
            assert!(matches!(
                Sync::<u32>::restore_committed(&key, active, staged, None, None),
                Err(Error::JournalReplaced)
            ));
        }
    }

    /// A different local journal or another seal of the same generation cannot replace the pinned file.
    #[test]
    fn rejects_foreign_writers_and_equal_generation_replacements() {
        let dek = AccountDek::generate().unwrap();
        let key = WorkspaceKey::new("alice", &dek).unwrap();
        let mut writer = Sync::<u32>::new().unwrap();
        let older = writer.journal(&key).unwrap();
        let mut restarted =
            Sync::<u32>::restore(&key, &older.sealed, None, Some(older.stamp)).unwrap();
        writer.queue(1).unwrap();
        restarted.queue(2).unwrap();
        let expected = writer.journal(&key).unwrap();
        let alternate = restarted.journal(&key).unwrap();
        assert_eq!(alternate.stamp.generation, expected.stamp.generation);
        assert!(matches!(
            Sync::<u32>::restore(&key, &alternate.sealed, None, Some(expected.stamp)),
            Err(Error::JournalReplaced)
        ));

        let mut foreign = Sync::<u32>::new().unwrap();
        let _ = foreign.journal(&key).unwrap();
        let _ = foreign.journal(&key).unwrap();
        let different = foreign.journal(&key).unwrap();
        assert!(different.stamp.generation > expected.stamp.generation);
        assert!(matches!(
            Sync::<u32>::restore(&key, &different.sealed, None, Some(expected.stamp)),
            Err(Error::JournalReplaced)
        ));
    }

    /// Verify account scope, authenticated revisions, randomized encryption, and input limits.
    #[test]
    fn envelopes_bind_account_revision_and_parent() {
        let dek = AccountDek::generate().unwrap();
        let other_dek = AccountDek::generate().unwrap();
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
