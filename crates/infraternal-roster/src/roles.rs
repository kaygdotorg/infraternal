//! Host roles as signed tags, and the two roster operations U5 adds (#801).
//!
//! A role (relay, secrets, ...) is a plain [`TagId`] in a host's signed
//! roster record. Its ID is derived from the role's name, so every peer that
//! knows the closed list in [`HostRole`] recognises it without a lookup:
//!
//! ```text
//! role tag = first 16 bytes of SHA-512("infraternal role tag v1" || 0x00 || name)
//! ```
//!
//! Any other tag stays opaque and grants nothing; it is a plain label (D491
//! Q4). Delegations such as the roster keeper or the permit publisher are not
//! roles and never become tags.
//!
//! This module freezes the wire form of the two new operations (contract
//! `contracts/u5-roles.md`):
//!
//! | Wire tag | Payload | Approver |
//! | --- | --- | --- |
//! | [`SET_HOST_TAGS_OP`] (15) | [`SetHostTags`] | an admin (passkey-gated); the host's owner through their person key only when the role tags stay exactly as they were (owner Q2, 2026-12-10) |
//! | [`ROTATE_HOST_KEY_OP`] (16) | [`HostKeyRotation`] | the host itself, signing with its old identity key under [`HOST_CHANGE_CONTEXT`] |
//!
//! They are [`crate::Operation::SetHostTags`] and
//! [`crate::Operation::RotateHostKey`]; the approval rules live with the
//! other operations' (`apply.rs`) and the rotation's clock and rate limits
//! in [`crate::keeper`]. The bytes below are the contract's and never
//! change in place.

use crate::codec::{Reader, Writer};
use crate::error::DecodeError;
use crate::ids::{InstallationId, TagId};
use crate::record::{CompositeKey, read_tags, write_tags};

/// Wire tag of [`SetHostTags`] inside a change.
pub const SET_HOST_TAGS_OP: u8 = 15;
/// Wire tag of [`HostKeyRotation`] inside a change.
pub const ROTATE_HOST_KEY_OP: u8 = 16;
/// Role byte of a host approving its own key rotation, after admin (1) and
/// person (2).
pub const HOST_APPROVER: u8 = 3;

/// Label hashed in front of a role name to make its tag.
pub const ROLE_TAG_DOMAIN: &[u8] = b"infraternal role tag v1";
/// The context a host signs its own rotation change under, with its old
/// identity key.
pub const HOST_CHANGE_CONTEXT: &str = "infraternal/roster/change/host/v1";
/// The context the new identity key proves itself under in a rotation.
pub const HOST_ROTATION_POSSESSION_CONTEXT: &str = "infraternal/roster/possession/host-rotation/v1";
/// Digest domain of the rotation possession statement.
pub const HOST_ROTATION_DOMAIN: &[u8] = b"infraternal roster host rotation v1";
/// Shortest time between two rotations of one host, in seconds: one a day.
/// A recovery (operation 14, admin or owner signed) is not limited by it.
pub const ROTATION_MIN_INTERVAL_SECS: u64 = 86_400;
/// How far a rotation's `accepted_at` may sit from the keeper's clock.
pub const ROTATION_CLOCK_SKEW_SECS: u64 = 300;

/// The closed list of roles a host can hold. Adding one is a contract
/// change; a peer that does not know a role treats its tag as plain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostRole {
    /// Carries mesh traffic for peers that cannot reach each other.
    Relay,
    /// Stores Secrets vaults (D491, #830).
    Secrets,
    /// Signs in to services on a person's behalf without showing the secret.
    CredentialProxy,
    /// Publishes a service to the internet.
    Publish,
    /// Keeps logs for other hosts.
    Logs,
    /// Serves the web interface.
    Ui,
    /// Keeps backups for other hosts.
    Backup,
}

impl HostRole {
    /// Every role, in name order.
    pub const ALL: [Self; 7] = [
        Self::Backup,
        Self::CredentialProxy,
        Self::Logs,
        Self::Publish,
        Self::Relay,
        Self::Secrets,
        Self::Ui,
    ];

    /// The role's name: the bytes hashed into its tag and the word the
    /// interface shows after `role:`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Secrets => "secrets",
            Self::CredentialProxy => "credential-proxy",
            Self::Publish => "publish",
            Self::Logs => "logs",
            Self::Ui => "ui",
            Self::Backup => "backup",
        }
    }

    /// The role's tag ID, as it appears in a signed host record.
    #[must_use]
    pub fn tag(self) -> TagId {
        role_tag(self.name())
    }

    /// The role a tag stands for, or `None` for a plain tag.
    #[must_use]
    pub fn from_tag(tag: &TagId) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.tag() == *tag)
    }
}

/// The tag ID of a role name. Exposed for vectors and the TS mirror; code
/// that grants anything goes through [`HostRole`].
#[must_use]
pub fn role_tag(name: &str) -> TagId {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha512::new();
    hasher.update(ROLE_TAG_DOMAIN);
    hasher.update([0]);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    TagId(id)
}

/// Replace every tag on one host (operation 15).
///
/// The whole set is written each time, so a retry is harmless and the
/// result never depends on the order changes arrive in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetHostTags {
    /// The live host whose tags change.
    pub installation_id: InstallationId,
    /// The new tags, strictly ascending; role tags and plain tags mixed.
    pub tags: Vec<TagId>,
    /// SHA-256 of the signed capability report the approver looked at
    /// ([`crate::host_statement`]). Required when `tags` holds a role tag
    /// the host did not already have, so the passkey approval is bound to
    /// the evidence it saw; `None` otherwise.
    pub capability_report: Option<[u8; 32]>,
}

impl SetHostTags {
    /// Append the canonical encoding (without the operation tag byte).
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.installation_id.0);
        write_tags(w, &self.tags);
        w.option(self.capability_report.as_ref(), |w, digest| w.raw(digest));
    }

    /// Read one payload.
    ///
    /// # Errors
    ///
    /// Any [`DecodeError`] for non-canonical input, including unsorted or
    /// duplicate tags.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            installation_id: InstallationId(r.array()?),
            tags: read_tags(r)?,
            capability_report: r.option(Reader::array::<32>)?,
        })
    }
}

/// A host replacing its own keys while it still holds the old one
/// (operation 16).
///
/// The old identity key approves the change ([`HOST_APPROVER`]) and the new
/// key proves itself over [`HostKeyRotation::possession_statement`]. The
/// keeper accepts at most one rotation per host per
/// [`ROTATION_MIN_INTERVAL_SECS`], measured on `accepted_at`, so a stolen
/// key cannot rotate the real host out in a loop. A host that lost its key
/// uses a recovery (operation 14) instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyRotation {
    /// The host that rotates; it keeps this ID.
    pub installation_id: InstallationId,
    /// The new composite identity key, never used or retired before.
    pub identity_key: CompositeKey,
    /// The new `WireGuard` key, or none when the host leaves the mesh.
    pub wireguard_key: Option<[u8; 32]>,
    /// Unix seconds the host proposed the rotation at; the keeper refuses
    /// it outside [`ROTATION_CLOCK_SKEW_SECS`] of its own clock.
    pub accepted_at: u64,
}

impl HostKeyRotation {
    /// Append the canonical encoding (without the operation tag byte).
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.installation_id.0);
        self.identity_key.write(w);
        w.option(self.wireguard_key.as_ref(), |w, key| w.raw(key));
        w.u64(self.accepted_at);
    }

    /// Read one payload.
    ///
    /// # Errors
    ///
    /// Any [`DecodeError`] for non-canonical input.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            installation_id: InstallationId(r.array()?),
            identity_key: CompositeKey::read(r)?,
            wireguard_key: r.option(Reader::array::<32>)?,
            accepted_at: r.u64()?,
        })
    }

    /// The statement the new key signs under
    /// [`HOST_ROTATION_POSSESSION_CONTEXT`]. It binds the deployment and the
    /// whole payload, so a proof never moves to another host or time.
    #[must_use]
    pub fn possession_statement(&self, deployment: &crate::DeploymentId) -> crate::Digest {
        let mut w = Writer::with_capacity(16 + crate::record::COMPOSITE_KEY_BYTES + 41);
        self.write(&mut w);
        crate::Digest::of(HOST_ROTATION_DOMAIN, &[&deployment.0, w.as_slice()])
    }
}

/// The label registry and role tag checks.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{contexts as roster, domains};

    /// Labels other parts of the product sign or hash under, which no U5
    /// label may equal. The Secrets write and delete labels are the
    /// Ed25519 version 1 and the D434 version 2 that JSEC-PQFIX moves to
    /// (#830); `v2` is reserved for it by this contract.
    const FOREIGN: [&str; 7] = [
        "infraternal/secrets/write/v1",
        "infraternal/secrets/delete/v1",
        "infraternal/secrets/write/v2",
        "infraternal/secrets/delete/v2",
        "infraternal/secrets/write-key/v1|",
        "infraternal.browser-extension.v2",
        "infraternal.release-manifest.v1",
    ];

    /// Every signature context and digest domain the roster crate knows is
    /// distinct, the U5 ones included, and none equals a foreign label. A
    /// signature or digest made for one purpose then never checks for
    /// another.
    #[test]
    fn every_label_is_unique() {
        let contexts = [
            roster::GENESIS,
            roster::CHANGE,
            roster::PERSON_CHANGE,
            roster::ORDER,
            roster::MACHINE_POSSESSION,
            roster::ADMIN_POSSESSION,
            roster::PERSON_POSSESSION,
            roster::MACHINE_REPLACEMENT_POSSESSION,
            roster::DELEGATION_POSSESSION,
            roster::CLAIM,
            roster::PERMIT_SUBKEY,
            roster::KEEPER_RECOVERY,
            HOST_CHANGE_CONTEXT,
            HOST_ROTATION_POSSESSION_CONTEXT,
            crate::host_statement::contexts::CAPABILITY,
            crate::host_statement::contexts::ROLE_STATUS,
            crate::host_statement::contexts::SAVE_RECEIPT,
        ];
        let domains: [&[u8]; 16] = [
            domains::GENESIS,
            domains::DELTA,
            domains::CHECKPOINT,
            domains::MACHINE,
            domains::ADMIN,
            domains::PERSON,
            domains::MACHINE_REPLACEMENT,
            domains::DELEGATION,
            domains::CLAIM,
            domains::SETUP_SECRET,
            domains::PERMIT_SUBKEY,
            domains::KEEPER_RECOVERY,
            HOST_ROTATION_DOMAIN,
            ROLE_TAG_DOMAIN,
            crate::ceremony::SIGNER_WRAP_LABEL.as_bytes(),
            crate::ceremony::SIGNER_PRF_LABEL.as_bytes(),
        ];
        let mut all: Vec<&[u8]> = contexts.iter().map(|label| label.as_bytes()).collect();
        all.extend(domains);
        all.extend(FOREIGN.iter().map(|label| label.as_bytes()));
        // The join link's HMAC and origin labels (contract join-link §11),
        // registered as foreign labels: nothing signs under them.
        let join_link = [
            crate::join_link::labels::MACHINE,
            crate::join_link::labels::APPROVER,
            crate::join_link::labels::ANCHOR,
            crate::join_link::labels::ORIGIN,
        ];
        all.extend(join_link.iter().map(|label| label.as_bytes()));
        // The first-anchor HMAC label and pairing purpose (contract
        // first-anchor §10), foreign labels too.
        let first_anchor = [
            crate::anchor_record::labels::BROWSER,
            crate::anchor_record::labels::PAIR_FLOOR,
        ];
        all.extend(first_anchor.iter().map(|label| label.as_bytes()));
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count, "two labels are equal");
    }

    /// Role tags are distinct, map back to their role, and a plain tag maps
    /// to none.
    #[test]
    fn role_tags_round_trip() {
        let mut tags: Vec<TagId> = HostRole::ALL.iter().map(|role| role.tag()).collect();
        for role in HostRole::ALL {
            assert_eq!(HostRole::from_tag(&role.tag()), Some(role));
        }
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), HostRole::ALL.len());
        assert_eq!(HostRole::from_tag(&TagId([0x44; 16])), None);
        assert_eq!(HostRole::from_tag(&role_tag("Secrets")), None);
    }
}
