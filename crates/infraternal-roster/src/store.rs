//! Durable pin store: a peer's verified roster on disk.
//!
//! The design asks a peer to "write the deployment ID, generation, digest and
//! reconstructible verified state atomically before using a new generation"
//! and to "recover from disk before admitting connections". Rewriting a
//! 20 MB snapshot for every change would be wasteful, so the store keeps:
//!
//! - `checkpoint-<generation>.bin`: a checkpoint of some earlier
//!   generation, named by it so a new checkpoint never overwrites the one
//!   the current pin names;
//! - `history-<generation>.bin`: up to [`HISTORY_KEPT`] changes ending at
//!   that checkpoint, each with the keeper key that ordered it, so a
//!   keeper-signed sibling of a recent change is still a proven fork after
//!   compaction or restart;
//! - `changes.log`: every change after that checkpoint, each one a 4-byte
//!   big-endian length and the change bytes;
//! - `pin.bin`: the newest [`Pin`] (deployment, generation, head digest)
//!   plus the checkpoint's own pin, replaced atomically;
//! - `fork.bin`, only after a proven fork: the two competing changes
//!   ([`ForkEvidence`]). While it exists, [`PinStore::load`] returns a
//!   halted verifier that refuses every change, so a restart does not
//!   forget the fork. [`PinStore::initialize`] with a verifier that is not
//!   halted (a pinned recovery or re-pair) removes it.
//!
//! Recording a change appends it to the log, syncs, and then replaces the
//! pin (write a temporary file, sync, rename, sync the directory). Only
//! after [`PinStore::record`] returns may the caller publish the new
//! generation. On load, the checkpoint must match its pin and the replayed
//! chain must reach the pinned head with that exact digest; every change is
//! verified again, so a tampered log cannot add anything. A log that ends
//! before the pinned head means the disk was rolled back: loading fails
//! closed and the peer re-pairs from a trusted checkpoint. A torn last
//! append (a crash inside [`PinStore::record`], before the pin moved) is
//! cut off on load, so the next append starts on a record boundary.
//!
//! [`PinStore::compact`] writes a fresh checkpoint and empties the log; the
//! caller runs it when the log grows past [`COMPACT_AFTER`] changes, on a
//! commit, never on a timer.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::PathBuf;

use crate::codec::Reader;
use crate::fsutil::{create_private_dir, sync_dir, write_atomic};
use crate::limits;
use crate::record::{COMPOSITE_KEY_BYTES, CompositeKey};
use std::sync::Arc;

use crate::error::{DecodeError, RosterError};
use crate::object::Pin;
use crate::verify::{ForkEvidence, Offer, SavedChange, Verifier};

/// Changes kept in the log before the caller should compact.
pub const COMPACT_AFTER: usize = 256;

/// Most retained changes saved with a checkpoint. Forks are signed by one
/// keeper and show up near the head; a peer further behind catches up from
/// the keeper, which keeps its full chain. 64 changes of about 14 KB with
/// their ordering keys add under 1 MB to a compaction.
pub const HISTORY_KEPT: usize = 64;

/// Errors from the pin store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A file operation failed.
    #[error("roster store I/O failed: {0}")]
    Io(#[from] io::Error),
    /// Stored data did not verify.
    #[error("roster store data refused: {0}")]
    Roster(#[from] RosterError),
    /// The change log ends before the pinned head: the disk was rolled back
    /// or truncated. Re-pair from a trusted checkpoint.
    #[error("roster store is behind its pin (rolled back or truncated)")]
    RolledBack,
    /// No roster has been stored yet.
    #[error("no roster stored")]
    Empty,
}

/// A directory holding one deployment's verified roster.
#[derive(Debug)]
pub struct PinStore {
    /// The directory, owned by this process and not shared.
    dir: PathBuf,
    /// Changes in the log since the last checkpoint.
    logged: usize,
}

/// Size of `pin.bin`: head pin then checkpoint pin.
const PIN_FILE_BYTES: usize = 2 * Pin::BYTES;

/// Largest valid history file.
const HISTORY_FILE_MAX: usize = HISTORY_KEPT * (COMPOSITE_KEY_BYTES + 4 + limits::MAX_DELTA_BYTES);

/// File holding fork evidence after a proven fork.
const FORK_FILE: &str = "fork.bin";

/// Largest valid `fork.bin`: a generation and two framed changes.
const FORK_FILE_MAX: usize = 8 + 2 * (4 + limits::MAX_DELTA_BYTES);

impl PinStore {
    /// Open (or create) the store directory. It is created with mode 0700
    /// on Unix.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when the directory cannot be created.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        create_private_dir(&dir)?;
        Ok(Self { dir, logged: 0 })
    }

    /// Admit a starting state from a checkpoint and the [`Pin`] that
    /// authenticates it, and store it as the new base (join link §7 step
    /// 4.2, D498). A host joining by link starts here: it needs no history
    /// before the pin and never sees the genesis.
    ///
    /// Only call this with a pin the caller already trusts, which for a join
    /// is the pin covered by a valid `tag_approver` or `tag_anchor`. The
    /// checkpoint must hash to the pin's state digest and carry its
    /// deployment, generation and head; anything else is refused before the
    /// store is touched. Like [`PinStore::initialize`], it replaces whatever
    /// the store held: a re-join writes into a fresh directory instead.
    ///
    /// Returns the verifier, ready to take the changes after the pin.
    ///
    /// # Errors
    ///
    /// [`StoreError::Roster`] when the checkpoint does not match the pin or
    /// does not decode, [`StoreError::Io`] on a write failure.
    pub fn admit_checkpoint(
        &mut self,
        checkpoint: &[u8],
        pin: &Pin,
    ) -> Result<Verifier, StoreError> {
        let verifier = Verifier::from_checkpoint(checkpoint, pin)?;
        let stored = self.initialize(&verifier)?;
        // The checkpoint encoding is canonical, so re-encoding the admitted
        // state gives the same digest; a mismatch would mean a codec bug.
        if stored != *pin {
            return Err(RosterError::PinMismatch.into());
        }
        Ok(verifier)
    }

    /// Store a freshly trusted verifier (from genesis or an out-of-band
    /// checkpoint) as the new base, replacing anything stored before.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] on a write failure.
    ///
    /// The store keeps the verifier's halt state: fork evidence is written
    /// when the verifier is halted and removed when it is not. Removing it
    /// is the last step, so a crash before it leaves the store halted.
    pub fn initialize(&mut self, verifier: &Verifier) -> Result<Pin, StoreError> {
        if let Some(evidence) = verifier.halted() {
            self.write_fork(evidence)?;
        }
        let (bytes, pin) = verifier.checkpoint();
        write_atomic(&self.dir, &checkpoint_name(pin.generation), &bytes)?;
        write_atomic(
            &self.dir,
            &history_name(pin.generation),
            &encode_history(verifier),
        )?;
        self.write_pin(&pin, &pin)?;
        write_atomic(&self.dir, "changes.log", &[])?;
        self.remove_old_checkpoints(pin.generation)?;
        if verifier.halted().is_none() {
            match fs::remove_file(self.dir.join(FORK_FILE)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => sync_dir(&self.dir)?,
            }
        }
        self.logged = 0;
        Ok(pin)
    }

    /// Offer a change to `verifier` and keep the store in step: an applied
    /// change is recorded, and a change that proves a fork has its
    /// evidence written before the error returns.
    ///
    /// This is the call peers use for every change from the network.
    ///
    /// # Errors
    ///
    /// The verifier's refusal ([`RosterError::Halted`] after a fork), or
    /// [`StoreError::Io`]. After an I/O error on an applied change the
    /// caller must not publish the verifier's new head: drop it and
    /// [`PinStore::load`] again.
    pub fn offer(&mut self, verifier: &mut Verifier, change: &[u8]) -> Result<Offer, StoreError> {
        match verifier.offer(change) {
            Ok(Offer::Applied) => {
                self.record(verifier, change)?;
                Ok(Offer::Applied)
            }
            Ok(other) => Ok(other),
            Err(error) => {
                if let Some(evidence) = verifier.halted() {
                    self.write_fork(evidence)?;
                }
                Err(error.into())
            }
        }
    }

    /// Persist one change the verifier just applied. Call it before
    /// publishing the new view.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] on a write failure; the caller must then not use
    /// the new generation.
    ///
    /// A halted verifier has its fork evidence written instead, and
    /// [`RosterError::Halted`] is returned.
    pub fn record(&mut self, verifier: &Verifier, change: &[u8]) -> Result<(), StoreError> {
        if let Some(evidence) = verifier.halted() {
            self.write_fork(evidence)?;
            return Err(RosterError::Halted.into());
        }
        let len = u32::try_from(change.len())
            .map_err(|_| RosterError::Decode(DecodeError::OverLimit("change bytes")))?;
        let mut log = OpenOptions::new()
            .append(true)
            .open(self.dir.join("changes.log"))?;
        log.write_all(&len.to_be_bytes())?;
        log.write_all(change)?;
        log.sync_all()?;
        let (_, base) = self.read_pins()?;
        let head = verifier.head();
        // The head pin carries no state digest: only the checkpoint pin
        // authenticates a snapshot, and the head is proven by replay.
        let pin = Pin {
            deployment: head.deployment,
            generation: head.generation,
            head: head.digest,
            state_digest: crate::ids::Digest::ZERO,
        };
        self.write_pin(&pin, &base)?;
        self.logged += 1;
        Ok(())
    }

    /// True when the log has grown enough to compact.
    #[must_use]
    pub fn should_compact(&self) -> bool {
        self.logged >= COMPACT_AFTER
    }

    /// Write a checkpoint of the current state and empty the log.
    ///
    /// The new checkpoint file is written first, then the pin naming it,
    /// then the log is emptied and the old checkpoint removed. A crash at
    /// any point leaves a loadable store: before the pin moves, the old
    /// checkpoint and log are intact; after, replay skips logged changes
    /// the new checkpoint already covers.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] on a write failure.
    pub fn compact(&mut self, verifier: &Verifier) -> Result<(), StoreError> {
        self.initialize(verifier).map(|_| ())
    }

    /// Remove checkpoint and history files other than the ones for `keep`.
    fn remove_old_checkpoints(&self, keep: u64) -> Result<(), StoreError> {
        let keep_names = [checkpoint_name(keep), history_name(keep)];
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else { continue };
            let base_file = name.starts_with("checkpoint-") || name.starts_with("history-");
            if base_file && !keep_names.iter().any(|k| k == name) {
                fs::remove_file(self.dir.join(name))?;
            }
        }
        Ok(())
    }

    /// Load and re-verify the stored roster.
    ///
    /// # Errors
    ///
    /// [`StoreError::Empty`] when nothing is stored,
    /// [`StoreError::RolledBack`] when the log does not reach the pinned
    /// head, or a verification error for tampered data.
    pub fn load(&mut self) -> Result<Verifier, StoreError> {
        let (head, base) = match self.read_pins() {
            Ok(pins) => pins,
            Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Err(StoreError::Empty);
            }
            Err(e) => return Err(e),
        };
        let checkpoint = fs::read(self.dir.join(checkpoint_name(base.generation)))?;
        let mut verifier = Verifier::from_checkpoint(&checkpoint, &base)?;
        verifier.restore_history(self.read_history(base.generation)?)?;
        let log = fs::read(self.dir.join("changes.log"))?;
        let mut rest = log.as_slice();
        let mut count = 0;
        while !rest.is_empty() {
            let len = match rest.first_chunk::<4>() {
                Some(prefix) => u32::from_be_bytes(*prefix) as usize,
                None => break,
            };
            if rest.len() < 4 + len {
                break;
            }
            let change = &rest[4..4 + len];
            rest = &rest[4 + len..];
            match verifier.offer(change)? {
                Offer::Applied => count += 1,
                Offer::Known | Offer::Stale => {}
                Offer::Gap { .. } => return Err(StoreError::RolledBack),
            }
        }
        if !rest.is_empty() {
            // A torn final append: record() syncs the log before it moves
            // the pin, so the pin never covers these bytes. Cut them off
            // before any new append lands behind them (#763 F2).
            let whole = (log.len() - rest.len()) as u64;
            let file = OpenOptions::new()
                .write(true)
                .open(self.dir.join("changes.log"))?;
            file.set_len(whole)?;
            file.sync_all()?;
        }
        let now = verifier.head();
        if head.deployment != now.deployment || now.generation < head.generation {
            return Err(StoreError::RolledBack);
        }
        if now.generation == head.generation && now.digest != head.head {
            return Err(RosterError::PinMismatch.into());
        }
        if let Some(evidence) = self.read_fork()? {
            verifier.restore_halt(evidence)?;
        }
        self.logged = count;
        Ok(verifier)
    }

    /// Read the history saved with the checkpoint for `generation`; empty
    /// when there is none (a store initialized before any change).
    fn read_history(&self, generation: u64) -> Result<Vec<SavedChange>, StoreError> {
        let mut bytes = Vec::new();
        match File::open(self.dir.join(history_name(generation))) {
            Ok(file) => file
                .take(HISTORY_FILE_MAX as u64 + 1)
                .read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut r = Reader::new(&bytes);
        let mut entries = Vec::new();
        while r.remaining() > 0 {
            if entries.len() == HISTORY_KEPT {
                return Err(RosterError::Decode(DecodeError::OverLimit("history")).into());
            }
            let key = CompositeKey(Box::new(
                r.array::<COMPOSITE_KEY_BYTES>()
                    .map_err(RosterError::from)?,
            ));
            let len = r.u32().map_err(RosterError::from)? as usize;
            if len > limits::MAX_DELTA_BYTES {
                return Err(RosterError::Decode(DecodeError::OverLimit("change bytes")).into());
            }
            entries.push((key, Arc::from(r.take(len).map_err(RosterError::from)?)));
        }
        Ok(entries)
    }

    /// Write fork evidence atomically: the generation, then each change
    /// with a 4-byte big-endian length.
    fn write_fork(&self, evidence: &ForkEvidence) -> Result<(), StoreError> {
        let mut bytes = Vec::with_capacity(16 + evidence.ours.len() + evidence.theirs.len());
        bytes.extend_from_slice(&evidence.generation.to_be_bytes());
        for change in [&evidence.ours, &evidence.theirs] {
            let len = u32::try_from(change.len())
                .map_err(|_| RosterError::Decode(DecodeError::OverLimit("change bytes")))?;
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(change);
        }
        Ok(write_atomic(&self.dir, FORK_FILE, &bytes)?)
    }

    /// Read stored fork evidence, if any.
    fn read_fork(&self) -> Result<Option<ForkEvidence>, StoreError> {
        let mut bytes = Vec::new();
        match File::open(self.dir.join(FORK_FILE)) {
            Ok(file) => file
                .take(FORK_FILE_MAX as u64 + 1)
                .read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut r = Reader::new(&bytes);
        let generation = r.u64().map_err(RosterError::from)?;
        let mut change = || -> Result<Arc<[u8]>, DecodeError> {
            let len = r.u32()? as usize;
            if len > limits::MAX_DELTA_BYTES {
                return Err(DecodeError::OverLimit("change bytes"));
            }
            Ok(Arc::from(r.take(len)?))
        };
        let ours = change().map_err(RosterError::from)?;
        let theirs = change().map_err(RosterError::from)?;
        r.finish().map_err(RosterError::from)?;
        Ok(Some(ForkEvidence {
            generation,
            ours,
            theirs,
        }))
    }

    /// Replace `pin.bin` atomically.
    fn write_pin(&self, head: &Pin, base: &Pin) -> Result<(), StoreError> {
        let mut bytes = head.to_bytes();
        bytes.extend_from_slice(&base.to_bytes());
        Ok(write_atomic(&self.dir, "pin.bin", &bytes)?)
    }

    /// Read the head pin and the checkpoint pin.
    fn read_pins(&self) -> Result<(Pin, Pin), StoreError> {
        let mut bytes = Vec::with_capacity(PIN_FILE_BYTES);
        File::open(self.dir.join("pin.bin"))?
            .take(PIN_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() != PIN_FILE_BYTES {
            return Err(RosterError::Decode(DecodeError::Truncated).into());
        }
        let head = Pin::from_bytes(&bytes[..Pin::BYTES]).map_err(RosterError::from)?;
        let base = Pin::from_bytes(&bytes[Pin::BYTES..]).map_err(RosterError::from)?;
        Ok((head, base))
    }
}

/// Encode the newest [`HISTORY_KEPT`] retained changes: for each, the
/// ordering key, a 4-byte big-endian length and the change bytes.
fn encode_history(verifier: &Verifier) -> Vec<u8> {
    let retained: Vec<_> = verifier.retained().collect();
    let kept = &retained[retained.len().saturating_sub(HISTORY_KEPT)..];
    let mut bytes = Vec::with_capacity(
        kept.iter()
            .map(|r| COMPOSITE_KEY_BYTES + 4 + r.bytes.len())
            .sum(),
    );
    for entry in kept {
        bytes.extend_from_slice(&entry.ordering_key.0[..]);
        // A retained change passed the 64 KiB decode limit.
        bytes.extend_from_slice(
            &u32::try_from(entry.bytes.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&entry.bytes);
    }
    bytes
}

/// File name of the history saved with the checkpoint for `generation`.
fn history_name(generation: u64) -> String {
    format!("history-{generation:020}.bin")
}

/// File name of the checkpoint for `generation`.
fn checkpoint_name(generation: u64) -> String {
    format!("checkpoint-{generation:020}.bin")
}
