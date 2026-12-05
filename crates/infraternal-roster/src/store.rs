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
//! - `changes.log`: every change after that checkpoint, each one a 4-byte
//!   big-endian length and the change bytes;
//! - `pin.bin`: the newest [`Pin`] (deployment, generation, head digest)
//!   plus the checkpoint's own pin, replaced atomically.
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

use crate::fsutil::{create_private_dir, write_atomic};

use crate::error::{DecodeError, RosterError};
use crate::object::Pin;
use crate::verify::{Offer, Verifier};

/// Changes kept in the log before the caller should compact.
pub const COMPACT_AFTER: usize = 256;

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

    /// Store a freshly trusted verifier (from genesis or an out-of-band
    /// checkpoint) as the new base, replacing anything stored before.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] on a write failure.
    pub fn initialize(&mut self, verifier: &Verifier) -> Result<Pin, StoreError> {
        let (bytes, pin) = verifier.checkpoint();
        write_atomic(&self.dir, &checkpoint_name(pin.generation), &bytes)?;
        self.write_pin(&pin, &pin)?;
        write_atomic(&self.dir, "changes.log", &[])?;
        self.remove_old_checkpoints(pin.generation)?;
        self.logged = 0;
        Ok(pin)
    }

    /// Persist one change the verifier just applied. Call it before
    /// publishing the new view.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] on a write failure; the caller must then not use
    /// the new generation.
    pub fn record(&mut self, verifier: &Verifier, change: &[u8]) -> Result<(), StoreError> {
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

    /// Remove checkpoint files other than the one for `keep`.
    fn remove_old_checkpoints(&self, keep: u64) -> Result<(), StoreError> {
        let keep_name = checkpoint_name(keep);
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with("checkpoint-") && name != keep_name {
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
        self.logged = count;
        Ok(verifier)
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

/// File name of the checkpoint for `generation`.
fn checkpoint_name(generation: u64) -> String {
    format!("checkpoint-{generation:020}.bin")
}
