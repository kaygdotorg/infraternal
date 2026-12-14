//! Linux mesh rotation with the host's own verified roster (#801, D498, D166).
//!
//! Mesh Prepare durably records its `WireGuard` candidate and leaves the predecessor live.
//! This module then journals a fresh composite identity alongside that candidate. Once the
//! coordinator requests the commit preflight on `roster.sync`, the host signs op 16 with its
//! current identity and the new identity proves possession. Only a verified, durably pinned
//! position that names both keys can install the composite key and authorize Mesh Commit.
//! Mesh writes its commit intent and switches only after that check.
//!
//! A prepared rotation survives restart in two owner-only journals. Mesh restores the old
//! key until commit intent exists. The host keeps the same pending composite seed even if an
//! acceptance reply was lost. It can finish installing the seed from the pin after a crash.
//! An offline keeper, a stale parent, clock skew or the daily limit leave the pair queued.
//! A fresh attempt uses the current parent and time after a bounded monotonic backoff.
//! A candidate the roster rules refuse remains on disk for diagnosis; it never goes live.
//!
//! The peer gate routes on the verified active predecessor while the keeper is unavailable.
//! After commit, the coordinator sends the accepted roster suffix before it sends that peer
//! the new mesh configuration. A peer that reconnects gets the same ordering. This uses the
//! existing control path without trusting dataplane packets as sync requests or admitting a
//! retired key after the new roster is known.

use std::{
    fs::OpenOptions,
    io::{self, Read as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    sync::Mutex,
    time::{Duration, Instant},
};

use infraternal_plugin_mesh::node_actions::RotationGate;
use infraternal_roster::{
    CompositeKey, Delta, DeploymentId, HostKeyRotation, PinnedView,
    codec::Reader,
    propose_rotation,
    roles::{ROTATION_CLOCK_SKEW_SECS, ROTATION_MIN_INTERVAL_SECS},
};
use infraternal_sig::{SECRET_KEY_BYTES, SecretKey};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::browser_peers::{self, IDENTITY_DIRECTORY, IdentityHome};

/// Fixed-size journal containing exactly one prepared rotation. Its name is kept with the
/// identity folder's other names ([`browser_peers::IDENTITY_ENTRIES`]).
const PENDING_FILE: &str = browser_peers::ROTATION_PENDING_FILE;
/// Identifies this version of the journal format.
const MARKER: [u8; 4] = *b"IRR1";
/// Fixed size prevents an oversized file from entering memory.
const PENDING_BYTES: usize = 4 + 16 + 32 + 16 + 8 + 32 + 32 + 8 + 8 + SECRET_KEY_BYTES;
/// Serialize journal access and bound retries of the one current candidate.
static RETRY: Mutex<Option<Retry>> = Mutex::new(None);

/// The keeper's clock and eligibility hint at the head offered by roster sync.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Window {
    /// The keeper's synchronized Unix time.
    pub(crate) now: u64,
    /// Earliest time the keeper allows this installation to propose another rotation.
    pub(crate) next_at: u64,
}

impl Window {
    /// Check clock skew and the shared daily limit before signing.
    fn admits(&self, now: u64) -> bool {
        now > 0 && now >= self.next_at && now.abs_diff(self.now) <= ROTATION_CLOCK_SKEW_SECS
    }
}

/// A single pending proposal attempt and its monotonic retry limit.
struct Retry {
    /// Mesh candidates are fresh and bind retries to one operation.
    candidate: [u8; 32],
    /// The earliest next attempt for this candidate.
    deadline: Instant,
    /// The delay applied to the last attempt, doubled up to five minutes.
    delay: Duration,
}

/// Both halves of a rotation, bound to the mesh operation and the deployment.
struct Pending {
    /// A key prepared for this deployment can only be proposed there.
    deployment: DeploymentId,
    /// The durable mesh operation UUID.
    operation: Uuid,
    /// The mesh operation sequence within its authority.
    sequence: u64,
    /// The live predecessor, which must still be in the pin before signing.
    previous: [u8; 32],
    /// The mesh candidate this identity was generated for.
    candidate: [u8; 32],
    /// Most recent timestamp signed for this pair, saved before sending.
    sent_at: u64,
    /// Upper bound on the last accepted rotation's timestamp.
    previous_at: u64,
    /// The seed stays private until the roster names its public key, then becomes the identity.
    key: SecretKey,
}

impl Pending {
    /// Whether the verified own record holds exactly this pair of public keys.
    fn accepted(&self, view: &PinnedView) -> bool {
        self.deployment == view.head.deployment
            && view.own_record().is_some_and(|record| {
                record.wireguard_key == Some(self.candidate)
                    && record.identity_key == CompositeKey::from_public(self.key.public_key())
            })
    }

    /// Refuse a malformed or foreign journal and read at most one fixed-size record.
    fn read(home: &IdentityHome) -> io::Result<Option<Self>> {
        let directory = home.data.join(IDENTITY_DIRECTORY);
        browser_peers::private_directory(&directory)?;
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(directory.join(PENDING_FILE))
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
            || metadata.len() != PENDING_BYTES as u64
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Zeroizing::new([0; PENDING_BYTES]);
        file.read_exact(bytes.as_mut_slice())?;
        Self::decode(home.installation, bytes.as_slice())
            .map(Some)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    /// Read the public fields and copy the seed directly into zeroizing storage.
    fn decode(installation: Uuid, bytes: &[u8]) -> Result<Self, infraternal_roster::DecodeError> {
        let mut reader = Reader::new(bytes);
        if reader.array::<4>()? != MARKER || reader.array::<16>()? != *installation.as_bytes() {
            return Err(infraternal_roster::DecodeError::InvalidValue(
                "host rotation journal",
            ));
        }
        let deployment = DeploymentId(reader.array()?);
        let operation = Uuid::from_bytes(reader.array()?);
        let sequence = reader.u64()?;
        let previous = reader.array()?;
        let candidate = reader.array()?;
        let sent_at = reader.u64()?;
        let previous_at = reader.u64()?;
        let mut seed = Zeroizing::new([0; SECRET_KEY_BYTES]);
        seed.copy_from_slice(reader.take(SECRET_KEY_BYTES)?);
        reader.finish()?;
        Ok(Self {
            deployment,
            operation,
            sequence,
            previous,
            candidate,
            sent_at,
            previous_at,
            key: SecretKey::from_seed_bytes(seed),
        })
    }

    /// Keep the secrets below the identity directory, durable before they can be signed.
    fn save(&self, home: &IdentityHome) -> io::Result<()> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(PENDING_BYTES));
        bytes.extend_from_slice(&MARKER);
        bytes.extend_from_slice(home.installation.as_bytes());
        bytes.extend_from_slice(&self.deployment.0);
        bytes.extend_from_slice(self.operation.as_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.previous);
        bytes.extend_from_slice(&self.candidate);
        bytes.extend_from_slice(&self.sent_at.to_be_bytes());
        bytes.extend_from_slice(&self.previous_at.to_be_bytes());
        bytes.extend_from_slice(self.key.seed_bytes());
        let directory = home.data.join(IDENTITY_DIRECTORY);
        browser_peers::write_identity_file(
            &directory,
            &directory.join(PENDING_FILE),
            PENDING_FILE,
            &bytes,
            true,
        )?;
        Ok(())
    }
}

/// The roster-backed local Mesh Prepare and Commit checks.
pub(crate) struct Gate;

impl RotationGate for Gate {
    /// Keep one queued pair across retries and coordinator sequence changes.
    fn before_prepare(&self, operation: &str, sequence: u64, live: [u8; 32]) -> io::Result<()> {
        let Some((home, view)) = anchored()? else {
            return Ok(());
        };
        let operation = parse_operation(operation)?;
        let _journal = RETRY.lock().map_err(|_| io::ErrorKind::Other)?;
        if let Some(pending) =
            Pending::read(home)?.filter(|entry| entry.deployment == view.head.deployment)
        {
            if pending.operation == operation && pending.sequence == sequence {
                return Ok(());
            }
            if !pending.accepted(&view) || live != pending.candidate {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        if !listed(&view, live) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    /// Save the new composite key before the prepared mesh key is advertised.
    fn prepared(
        &self,
        operation: &str,
        sequence: u64,
        previous: [u8; 32],
        candidate: [u8; 32],
    ) -> io::Result<()> {
        let Some((home, view)) = anchored()? else {
            return Ok(());
        };
        let operation = parse_operation(operation)?;
        let mut retry = RETRY.lock().map_err(|_| io::ErrorKind::Other)?;
        let mut previous_at = 0;
        if let Some(pending) =
            Pending::read(home)?.filter(|entry| entry.deployment == view.head.deployment)
        {
            if pending.operation == operation && pending.sequence == sequence {
                return if pending.candidate == candidate {
                    Ok(())
                } else {
                    Err(io::ErrorKind::InvalidData.into())
                };
            }
            if !pending.accepted(&view) || previous != pending.candidate {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            previous_at = pending.sent_at;
        }
        if !listed(&view, previous) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let key = SecretKey::generate()
            .map_err(|_| io::Error::other("could not generate rotation identity"))?;
        Pending {
            deployment: view.head.deployment,
            operation,
            sequence,
            previous,
            candidate,
            sent_at: 0,
            previous_at,
            key,
        }
        .save(home)?;
        *retry = None;
        Ok(())
    }

    /// Demand a verified own record and the corresponding installed composite key.
    fn authorize_commit(
        &self,
        operation: &str,
        sequence: u64,
        live: [u8; 32],
        candidate: [u8; 32],
    ) -> io::Result<()> {
        let Some((home, view)) = anchored()? else {
            return Ok(());
        };
        if !listed(&view, candidate) {
            // A host may have anchored after the mesh prepared. Queue that
            // same durable candidate and let the next sync submit it.
            self.prepared(operation, sequence, live, candidate)?;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        ready(home, &view, candidate)
    }
}

/// Check the candidate against the host's own record, never another host's key.
fn listed(view: &PinnedView, candidate: [u8; 32]) -> bool {
    view.own_record()
        .is_some_and(|record| record.wireguard_key == Some(candidate))
}

/// Require both verified keys before Mesh can even record its commit intent.
fn ready(home: &IdentityHome, view: &PinnedView, candidate: [u8; 32]) -> io::Result<()> {
    if !listed(view, candidate) {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    reconcile(home, view)?;
    let key = browser_peers::identity(Some(home))?;
    if !view
        .own_record()
        .is_some_and(|record| record.identity_key == CompositeKey::from_public(key.public_key()))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Return the admitted host and its pin, or the legacy mode before anchoring.
fn anchored() -> io::Result<Option<(&'static IdentityHome, std::sync::Arc<PinnedView>)>> {
    crate::host_roster::rotation_view()
}

/// The mesh validates the same UUID before creating its durable journal.
fn parse_operation(operation: &str) -> io::Result<Uuid> {
    Uuid::try_parse(operation).map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// Complete an accepted rotation after a sync or restart. Each step is idempotent:
/// it is safe to find either the older identity file or the accepted one.
pub(crate) fn reconcile(home: &IdentityHome, view: &PinnedView) -> io::Result<()> {
    let _journal = RETRY.lock().map_err(|_| io::ErrorKind::Other)?;
    let Some(pending) = Pending::read(home)?.filter(|entry| entry.accepted(view)) else {
        return Ok(());
    };
    let current = browser_peers::identity(Some(home))?;
    if CompositeKey::from_public(current.public_key())
        != CompositeKey::from_public(pending.key.public_key())
    {
        browser_peers::install_rotated_identity(home, pending.key)?;
    }
    // Retain the receipt's upper time bound for the next rotation. Both
    // private files now hold the same key; staging the next pair replaces
    // the journal and copies that time bound.
    Ok(())
}

/// Build one proposal at the verified common head, if the clock allows a retry.
pub(crate) fn propose(
    home: &IdentityHome,
    view: &PinnedView,
    window: &Window,
    now: u64,
    monotonic: Instant,
) -> io::Result<Option<Delta>> {
    if !window.admits(now) {
        return Ok(None);
    }
    let mut retry = RETRY.lock().map_err(|_| io::ErrorKind::Other)?;
    let Some(mut pending) =
        Pending::read(home)?.filter(|entry| entry.deployment == view.head.deployment)
    else {
        return Ok(None);
    };
    if pending.previous_at != 0
        && now
            < pending
                .previous_at
                .saturating_add(ROTATION_MIN_INTERVAL_SECS)
    {
        return Ok(None);
    }
    if retry
        .as_ref()
        .is_some_and(|retry| retry.candidate == pending.candidate && monotonic < retry.deadline)
    {
        return Ok(None);
    }
    let Some(record) = view
        .own_record()
        .filter(|record| record.wireguard_key == Some(pending.previous))
    else {
        return Ok(None);
    };
    let identity = browser_peers::identity(Some(home))?;
    if record.identity_key != CompositeKey::from_public(identity.public_key()) {
        return Ok(None);
    }
    let delay = retry
        .as_ref()
        .filter(|retry| retry.candidate == pending.candidate)
        .map_or(Duration::from_secs(5), |retry| {
            (retry.delay * 2).min(Duration::from_secs(300))
        });
    *retry = Some(Retry {
        candidate: pending.candidate,
        deadline: monotonic + delay,
        delay,
    });
    let change = HostKeyRotation {
        installation_id: view.installation,
        identity_key: CompositeKey::from_public(pending.key.public_key()),
        wireguard_key: Some(pending.candidate),
        accepted_at: now,
    };
    let proposal =
        propose_rotation(&view.state, change, &identity, &pending.key).map_err(io::Error::other)?;
    pending.sent_at = pending.sent_at.max(now);
    pending.save(home)?;
    Ok(Some(proposal))
}

/// Test installations and a keeper exercise journal recovery and authorization.
#[cfg(test)]
mod tests;
