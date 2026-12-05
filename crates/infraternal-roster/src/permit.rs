//! The permit publisher role: short-lived grant subkeys for session permits.
//!
//! Owner choice Q3 a (2026-12-05): a roster delegation with role
//! [`Role::PermitPublisher`] may delegate short-lived composite grant
//! subkeys. The subkey signs session permits (J1527 `session.permit`); this
//! module only covers the delegation from the roster to the subkey:
//!
//! - [`GrantSubkey`] is the statement the publisher signs: deployment,
//!   publisher delegation ID and epoch, the subkey, and its validity window;
//! - [`GrantSubkey::verify`] checks it against a verified roster state.
//!
//! The window is capped at [`MAX_SUBKEY_LIFETIME_SECS`] (24 hours, the J1527
//! recommendation for grant key lifetime) plus [`CLOCK_SKEW_SECS`]. An
//! admin withdraws the publisher, or replaces its key with a higher epoch,
//! in a new roster generation; from the moment a peer pins that generation
//! every subkey under the old delegation or epoch is refused, even inside
//! its window.
//!
//! The role is the same process as the server by default but a separate
//! key. Its exposure is explicit: whoever holds the publisher key can mint
//! subkeys until its withdrawal reaches the peer; the short lifetime bounds
//! the theft of one subkey only.

use crate::codec::{Reader, Writer};
use crate::error::{DecodeError, RosterError};
use crate::ids::{DelegationId, DeploymentId, Digest};
use crate::object::{RawSignature, contexts, domains, verify_with};
use crate::record::{COMPOSITE_KEY_BYTES, CompositeKey, Role};
use crate::state::RosterState;

/// Longest validity of one grant subkey, in seconds (24 hours).
pub const MAX_SUBKEY_LIFETIME_SECS: u64 = 24 * 60 * 60;
/// Clock skew tolerated on each edge of the window, in seconds (J1527).
pub const CLOCK_SKEW_SECS: u64 = 60;

/// A grant subkey delegated by a permit publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSubkey {
    /// Deployment.
    pub deployment: DeploymentId,
    /// The publisher delegation that signs.
    pub publisher: DelegationId,
    /// The publisher delegation epoch at signing.
    pub epoch: u64,
    /// The subkey that will sign permits.
    pub subkey: CompositeKey,
    /// Start of validity, Unix seconds, inclusive.
    pub not_before: u64,
    /// End of validity, Unix seconds, exclusive.
    pub not_after: u64,
    /// The publisher's signature over [`GrantSubkey::statement`].
    pub signature: RawSignature,
}

impl GrantSubkey {
    /// The digest the publisher signs.
    #[must_use]
    pub fn statement(
        deployment: &DeploymentId,
        publisher: &DelegationId,
        epoch: u64,
        subkey: &CompositeKey,
        not_before: u64,
        not_after: u64,
    ) -> Digest {
        let mut w = Writer::with_capacity(32 + 16 + 8 + COMPOSITE_KEY_BYTES + 16);
        w.raw(&deployment.0);
        w.raw(&publisher.0);
        w.u64(epoch);
        w.raw(&subkey.0[..]);
        w.u64(not_before);
        w.u64(not_after);
        Digest::of(domains::PERMIT_SUBKEY, &[w.as_slice()])
    }

    /// Sign a new subkey delegation with the publisher's role key.
    ///
    /// # Errors
    ///
    /// [`RosterError::Refused`] for a window longer than the cap or empty,
    /// [`RosterError::Signature`] when signing fails.
    pub fn sign(
        deployment: DeploymentId,
        publisher: &crate::build::RoleKey,
        epoch: u64,
        subkey: CompositeKey,
        not_before: u64,
        not_after: u64,
    ) -> Result<Self, RosterError> {
        check_window(not_before, not_after)?;
        let statement = Self::statement(
            &deployment,
            &publisher.delegation_id,
            epoch,
            &subkey,
            not_before,
            not_after,
        );
        let signature = publisher
            .sign(contexts::PERMIT_SUBKEY, &statement.0)
            .map_err(|_| RosterError::Signature("permit publisher could not sign"))?;
        Ok(Self {
            deployment,
            publisher: publisher.delegation_id,
            epoch,
            subkey,
            not_before,
            not_after,
            signature,
        })
    }

    /// Check the subkey against the roster and the verifier's clock.
    ///
    /// Callers cache a passing result per subkey and roster generation; it
    /// is separate from checking each permit and the client's live proof.
    ///
    /// # Errors
    ///
    /// [`RosterError::Refused`] when the publisher is withdrawn, not a
    /// publisher, at another epoch, or the window is over the cap or does
    /// not contain `now`; [`RosterError::Signature`] for a bad signature.
    pub fn verify(&self, state: &RosterState, now: u64) -> Result<(), RosterError> {
        if self.deployment != state.deployment() {
            return Err(RosterError::WrongDeployment);
        }
        let delegation = state
            .delegation(&self.publisher)
            .ok_or(RosterError::Refused(
                "permit publisher is not in the roster",
            ))?;
        if delegation.role != Role::PermitPublisher {
            return Err(RosterError::Refused("delegation is not a permit publisher"));
        }
        if delegation.epoch != self.epoch {
            return Err(RosterError::Refused("permit publisher epoch has changed"));
        }
        check_window(self.not_before, self.not_after)?;
        if now.saturating_add(CLOCK_SKEW_SECS) < self.not_before
            || now >= self.not_after.saturating_add(CLOCK_SKEW_SECS)
        {
            return Err(RosterError::Refused("grant subkey is outside its window"));
        }
        let statement = Self::statement(
            &self.deployment,
            &self.publisher,
            self.epoch,
            &self.subkey,
            self.not_before,
            self.not_after,
        );
        verify_with(
            &delegation.key,
            contexts::PERMIT_SUBKEY,
            &statement.0,
            &self.signature,
            "permit publisher",
        )
    }

    /// Encode the delegation for transport.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(
            32 + 16 + 8 + COMPOSITE_KEY_BYTES + 16 + crate::record::SIGNATURE_BYTES,
        );
        w.raw(&self.deployment.0);
        w.raw(&self.publisher.0);
        w.u64(self.epoch);
        w.raw(&self.subkey.0[..]);
        w.u64(self.not_before);
        w.u64(self.not_after);
        w.raw(&self.signature.0[..]);
        w.into_bytes()
    }

    /// Decode a delegation (verify it separately).
    ///
    /// # Errors
    ///
    /// Any decode error, including trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let deployment = DeploymentId(r.array()?);
        let publisher = DelegationId(r.array()?);
        let epoch = r.u64()?;
        let mut key = Box::new([0; COMPOSITE_KEY_BYTES]);
        key.copy_from_slice(r.take(COMPOSITE_KEY_BYTES)?);
        let not_before = r.u64()?;
        let not_after = r.u64()?;
        let mut sig = Box::new([0; crate::record::SIGNATURE_BYTES]);
        sig.copy_from_slice(r.take(crate::record::SIGNATURE_BYTES)?);
        r.finish()?;
        Ok(Self {
            deployment,
            publisher,
            epoch,
            subkey: CompositeKey(key),
            not_before,
            not_after,
            signature: RawSignature(sig),
        })
    }
}

/// Refuse an empty window or one longer than the lifetime cap.
fn check_window(not_before: u64, not_after: u64) -> Result<(), RosterError> {
    if not_after <= not_before {
        return Err(RosterError::Refused("grant subkey window is empty"));
    }
    if not_after - not_before > MAX_SUBKEY_LIFETIME_SECS {
        return Err(RosterError::Refused("grant subkey window exceeds 24 hours"));
    }
    Ok(())
}
