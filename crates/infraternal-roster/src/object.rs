//! The three signed or pinned roster objects: genesis, change and checkpoint.
//!
//! Every object starts with the same [`Header`]: a format marker, the
//! deployment ID, the generation, the parent digest and an object type.
//!
//! | Object | Authenticated by |
//! | --- | --- |
//! | [`Genesis`] | its digest, pinned out of band, plus a signature from every admin and the keeper in it (proof that each holds its key) |
//! | [`Delta`] | one admin signature (except a setup claim), the keeper countersignature, and a possession proof from any new key |
//! | [`Checkpoint`] | only its state digest, which must match a pin the reader already trusts |
//!
//! A change's generation ID is the SHA-512 of its header, operation and
//! signer IDs, without the randomized signature bytes, so the same request
//! always has the same ID. Each signature role uses its own D434 context
//! string ([`contexts`]); a signature made for one role never verifies in
//! another.

use crate::codec::{Reader, Writer};
use crate::error::{DecodeError, RosterError};
use crate::ids::{
    AccountId, AdminId, DelegationId, DeploymentId, Digest, InstallationId, PolicyId, RequestId,
};
use crate::limits;
use crate::record::{AdminRecord, Delegation, MachineRecord, SIGNATURE_BYTES, SetupPolicy};
use crate::state::RosterState;

/// Four-byte marker at the start of every roster object, version 1.
pub const FORMAT_MARKER: [u8; 4] = *b"IFR1";
/// Encoded header size.
pub const HEADER_BYTES: usize = 4 + 32 + 8 + 64 + 1;

/// D434 signature contexts, one per role. Each is fixed at the verifier.
pub mod contexts {
    /// Admins and keeper signing the genesis digest.
    pub const GENESIS: &str = "infraternal/roster/genesis/v1";
    /// An admin approving one change.
    pub const CHANGE: &str = "infraternal/roster/change/v1";
    /// The keeper ordering one change (one child per parent).
    pub const ORDER: &str = "infraternal/roster/order/v1";
    /// A new machine key proving possession.
    pub const MACHINE_POSSESSION: &str = "infraternal/roster/possession/machine/v1";
    /// A new admin key proving possession.
    pub const ADMIN_POSSESSION: &str = "infraternal/roster/possession/admin/v1";
    /// A new delegation key proving possession.
    pub const DELEGATION_POSSESSION: &str = "infraternal/roster/possession/delegation/v1";
    /// A machine proving possession inside a setup claim.
    pub const CLAIM: &str = "infraternal/roster/claim/v1";
    /// The permit publisher delegating a grant subkey.
    pub const PERMIT_SUBKEY: &str = "infraternal/roster/permit-subkey/v1";
    /// An admin confirming the head an Unproven or Halted keeper resumes
    /// from.
    pub const KEEPER_RECOVERY: &str = "infraternal/roster/keeper-recovery/v1";
}

/// Digest domains, distinct from the signature contexts.
pub(crate) mod domains {
    /// Genesis digest.
    pub const GENESIS: &[u8] = b"infraternal roster genesis digest v1";
    /// Change generation ID.
    pub const DELTA: &[u8] = b"infraternal roster change digest v1";
    /// Checkpoint state digest.
    pub const CHECKPOINT: &[u8] = b"infraternal roster checkpoint digest v1";
    /// Possession statement for a machine record.
    pub const MACHINE: &[u8] = b"infraternal roster machine possession v1";
    /// Possession statement for an admin record.
    pub const ADMIN: &[u8] = b"infraternal roster admin possession v1";
    /// Possession statement for a delegation.
    pub const DELEGATION: &[u8] = b"infraternal roster delegation possession v1";
    /// Setup claim statement.
    pub const CLAIM: &[u8] = b"infraternal roster setup claim v1";
    /// Setup secret commitment.
    pub const SETUP_SECRET: &[u8] = b"infraternal roster setup secret v1";
    /// Permit subkey statement.
    pub const PERMIT_SUBKEY: &[u8] = b"infraternal roster permit subkey v1";
    /// Keeper recovery statement. Only the keeper signs it, so a verifier-only build (the
    /// browser peer, `default-features = false`) never reads it.
    #[cfg_attr(not(feature = "keeper"), allow(dead_code))]
    pub const KEEPER_RECOVERY: &[u8] = b"infraternal roster keeper recovery v1";
}

/// Which object follows the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectType {
    /// Generation zero.
    Genesis = 1,
    /// One ordered change.
    Delta = 2,
    /// Full state at a committed head.
    Checkpoint = 3,
}

/// The header every roster object starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Deployment this object belongs to.
    pub deployment: DeploymentId,
    /// Generation this object produces (or, for a checkpoint, describes).
    pub generation: u64,
    /// Parent head digest. Zero for genesis; for a checkpoint, the head
    /// digest the state results from.
    pub parent: Digest,
    /// Object type.
    pub object_type: ObjectType,
}

impl Header {
    /// Append the canonical header.
    pub fn write(&self, w: &mut Writer) {
        w.raw(&FORMAT_MARKER);
        w.raw(&self.deployment.0);
        w.u64(self.generation);
        w.raw(&self.parent.0);
        w.u8(self.object_type as u8);
    }

    /// Read a header.
    ///
    /// # Errors
    ///
    /// [`DecodeError::WrongFormat`] for another marker, or any field error.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        if r.array::<4>()? != FORMAT_MARKER {
            return Err(DecodeError::WrongFormat);
        }
        let deployment = DeploymentId(r.array()?);
        let generation = r.u64()?;
        let parent = Digest(r.array()?);
        let object_type = match r.u8()? {
            1 => ObjectType::Genesis,
            2 => ObjectType::Delta,
            3 => ObjectType::Checkpoint,
            _ => return Err(DecodeError::InvalidValue("object type")),
        };
        Ok(Self {
            deployment,
            generation,
            parent,
            object_type,
        })
    }

    /// Canonical header bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(HEADER_BYTES);
        self.write(&mut w);
        w.into_bytes()
    }

    /// Peek at the header of an encoded object without decoding the rest,
    /// to route it (for example to tell a change from a checkpoint).
    ///
    /// # Errors
    ///
    /// Any header decode error.
    pub fn peek(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::read(&mut Reader::new(bytes))
    }
}

/// A raw composite signature.
#[derive(Clone, PartialEq, Eq)]
pub struct RawSignature(pub Box<[u8; SIGNATURE_BYTES]>);

impl RawSignature {
    /// Wrap a signature produced by [`infraternal_sig::SecretKey::sign`].
    #[must_use]
    pub fn from_sig(signature: &infraternal_sig::Signature) -> Self {
        Self(Box::new(*signature.as_bytes()))
    }

    /// Convert for verification.
    #[must_use]
    pub fn to_sig(&self) -> infraternal_sig::Signature {
        infraternal_sig::Signature::from_bytes(*self.0)
    }

    /// Append the raw bytes.
    fn write(&self, w: &mut Writer) {
        w.raw(&self.0[..]);
    }

    /// Read raw bytes.
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let bytes = r.take(SIGNATURE_BYTES)?;
        let mut boxed = Box::new([0; SIGNATURE_BYTES]);
        boxed.copy_from_slice(bytes);
        Ok(Self(boxed))
    }
}

/// Signatures are opaque in debug output.
impl std::fmt::Debug for RawSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawSignature(..)")
    }
}

/// Verify `signature` by `key` over `message` under `context`.
///
/// # Errors
///
/// [`RosterError::Signature`] with `what` when the key is invalid or either
/// half of the signature fails.
pub(crate) fn verify_with(
    key: &crate::record::CompositeKey,
    context: &str,
    message: &[u8],
    signature: &RawSignature,
    what: &'static str,
) -> Result<(), RosterError> {
    let public = key.parse().map_err(|_| RosterError::Signature(what))?;
    public
        .verify(context, message, &signature.to_sig())
        .map_err(|_| RosterError::Signature(what))
}

/// One roster operation. Each change carries exactly one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// Admit a machine (admin approved, machine proves its key).
    AddMachine(MachineRecord),
    /// Remove a machine and retire its ID and keys.
    RemoveMachine(InstallationId),
    /// Add an administrator device key (candidate proves its key).
    AddAdmin(AdminRecord),
    /// Remove one administrator device key and cancel its setup policies.
    RemoveAdmin(AdminId),
    /// Remove every administrator key of one account.
    RemoveAccount(AccountId),
    /// Set or replace a service delegation (new key proves possession).
    SetDelegation(Delegation),
    /// Withdraw a service delegation (never the keeper; replace it instead).
    WithdrawDelegation(DelegationId),
    /// Commit a setup policy (the roster half of a join key).
    IssueSetupPolicy(SetupPolicy),
    /// Revoke a setup policy; machines it admitted stay until removed.
    RevokeSetupPolicy(PolicyId),
    /// One setup use, committed by the keeper without an admin present.
    ClaimSetupUse(SetupClaimOp),
    /// Remove one continuously offline setup machine under its signed policy.
    RemoveOfflineSetupMachine(OfflineSetupRemoval),
}

/// The reason and timing stored in the signed roster for an unattended removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineSetupRemoval {
    /// Policy that authorized this installation and its offline window.
    pub policy_id: PolicyId,
    /// The admitted machine to retire.
    pub installation_id: InstallationId,
    /// Trusted Unix second when the keeper started the offline window.
    pub offline_since: u64,
    /// Trusted Unix second when the keeper retired the installation.
    pub removed_at: u64,
}

/// The committed form of one setup use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupClaimOp {
    /// The policy spent.
    pub policy_id: PolicyId,
    /// The installer's request ID.
    pub request_id: RequestId,
    /// Use number, exactly one above the policy's previous count.
    pub use_number: u32,
    /// Keeper's trusted time at acceptance (Unix seconds).
    pub accepted_at: u64,
    /// The machine admitted.
    pub record: MachineRecord,
}

impl Operation {
    /// Wire tag of each operation.
    fn tag(&self) -> u8 {
        match self {
            Self::AddMachine(_) => 1,
            Self::RemoveMachine(_) => 2,
            Self::AddAdmin(_) => 3,
            Self::RemoveAdmin(_) => 4,
            Self::RemoveAccount(_) => 5,
            Self::SetDelegation(_) => 6,
            Self::WithdrawDelegation(_) => 7,
            Self::IssueSetupPolicy(_) => 8,
            Self::RevokeSetupPolicy(_) => 9,
            Self::ClaimSetupUse(_) => 10,
            Self::RemoveOfflineSetupMachine(_) => 11,
        }
    }

    /// True when an administrator must sign the change. A setup claim or
    /// offline removal uses the administrator signature on the policy.
    #[must_use]
    pub fn needs_admin(&self) -> bool {
        !matches!(
            self,
            Self::ClaimSetupUse(_) | Self::RemoveOfflineSetupMachine(_)
        )
    }

    /// True when the change carries a possession proof from a new key.
    #[must_use]
    pub fn needs_subject_proof(&self) -> bool {
        matches!(
            self,
            Self::AddMachine(_)
                | Self::AddAdmin(_)
                | Self::SetDelegation(_)
                | Self::ClaimSetupUse(_)
        )
    }

    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.u8(self.tag());
        match self {
            Self::AddMachine(record) => record.write(w),
            Self::RemoveMachine(id) => w.raw(&id.0),
            Self::AddAdmin(record) => record.write(w),
            Self::RemoveAdmin(id) => w.raw(&id.0),
            Self::RemoveAccount(id) => w.raw(&id.0),
            Self::SetDelegation(delegation) => delegation.write(w),
            Self::WithdrawDelegation(id) => w.raw(&id.0),
            Self::IssueSetupPolicy(policy) => policy.write(w),
            Self::RevokeSetupPolicy(id) => w.raw(&id.0),
            Self::ClaimSetupUse(claim) => {
                w.raw(&claim.policy_id.0);
                w.raw(&claim.request_id.0);
                w.u32(claim.use_number);
                w.u64(claim.accepted_at);
                claim.record.write(w);
            }
            Self::RemoveOfflineSetupMachine(removal) => {
                w.raw(&removal.policy_id.0);
                w.raw(&removal.installation_id.0);
                w.u64(removal.offline_since);
                w.u64(removal.removed_at);
            }
        }
    }

    /// Read one operation.
    ///
    /// # Errors
    ///
    /// [`DecodeError::InvalidValue`] for an unknown tag, or any field error.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            1 => Self::AddMachine(MachineRecord::read(r)?),
            2 => Self::RemoveMachine(InstallationId(r.array()?)),
            3 => Self::AddAdmin(AdminRecord::read(r)?),
            4 => Self::RemoveAdmin(AdminId(r.array()?)),
            5 => Self::RemoveAccount(AccountId(r.array()?)),
            6 => Self::SetDelegation(Delegation::read(r)?),
            7 => Self::WithdrawDelegation(DelegationId(r.array()?)),
            8 => Self::IssueSetupPolicy(SetupPolicy::read(r)?),
            9 => Self::RevokeSetupPolicy(PolicyId(r.array()?)),
            10 => Self::ClaimSetupUse(SetupClaimOp {
                policy_id: PolicyId(r.array()?),
                request_id: RequestId(r.array()?),
                use_number: r.u32()?,
                accepted_at: r.u64()?,
                record: MachineRecord::read(r)?,
            }),
            11 => Self::RemoveOfflineSetupMachine(OfflineSetupRemoval {
                policy_id: PolicyId(r.array()?),
                installation_id: InstallationId(r.array()?),
                offline_since: r.u64()?,
                removed_at: r.u64()?,
            }),
            _ => return Err(DecodeError::InvalidValue("operation")),
        })
    }
}

/// The statement a new key signs to prove possession, bound to the
/// deployment and to the exact record it enters with.
#[must_use]
pub fn possession_statement(deployment: &DeploymentId, op: &Operation) -> Option<Digest> {
    match op {
        Operation::AddMachine(record) => Some(machine_statement(deployment, record)),
        Operation::AddAdmin(record) => Some(Digest::of(
            domains::ADMIN,
            &[&deployment.0, &record.to_bytes()],
        )),
        Operation::SetDelegation(delegation) => {
            let mut w = Writer::with_capacity(limits::DELEGATION_BYTES);
            delegation.write(&mut w);
            Some(Digest::of(
                domains::DELEGATION,
                &[&deployment.0, w.as_slice()],
            ))
        }
        Operation::ClaimSetupUse(claim) => Some(claim_statement(
            deployment,
            &claim.policy_id,
            &claim.request_id,
            &claim.record,
        )),
        _ => None,
    }
}

/// The context a possession proof for `op` is signed under.
#[must_use]
pub fn possession_context(op: &Operation) -> &'static str {
    match op {
        Operation::AddAdmin(_) => contexts::ADMIN_POSSESSION,
        Operation::SetDelegation(_) => contexts::DELEGATION_POSSESSION,
        Operation::ClaimSetupUse(_) => contexts::CLAIM,
        _ => contexts::MACHINE_POSSESSION,
    }
}

/// The machine possession statement, also used by the D168 cutover.
#[must_use]
pub fn machine_statement(deployment: &DeploymentId, record: &MachineRecord) -> Digest {
    Digest::of(domains::MACHINE, &[&deployment.0, &record.to_bytes()])
}

/// The statement a joining machine signs in a setup claim. It binds the
/// policy, the request ID and the exact record, so a captured claim cannot
/// be replayed under another request or with other keys.
#[must_use]
pub fn claim_statement(
    deployment: &DeploymentId,
    policy_id: &PolicyId,
    request_id: &RequestId,
    record: &MachineRecord,
) -> Digest {
    Digest::of(
        domains::CLAIM,
        &[
            &deployment.0,
            &policy_id.0,
            &request_id.0,
            &record.to_bytes(),
        ],
    )
}

/// One roster change: a header, one operation and its signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    /// Header; generation is the parent's plus one.
    pub header: Header,
    /// The operation.
    pub op: Operation,
    /// The approving admin, for every operation except a setup claim.
    pub admin_id: Option<AdminId>,
    /// The keeper delegation that orders the change.
    pub keeper_id: DelegationId,
    /// Possession proof from the new key, when the operation adds one.
    pub subject_sig: Option<RawSignature>,
    /// The admin signature over the generation ID.
    pub admin_sig: Option<RawSignature>,
    /// The keeper countersignature over the generation ID. `None` only
    /// while a proposal travels from the admin to the keeper.
    pub keeper_sig: Option<RawSignature>,
}

impl Delta {
    /// The generation ID: SHA-512 over header, operation and signer IDs.
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut w = Writer::with_capacity(HEADER_BYTES + limits::MACHINE_RECORD_MIN_BYTES + 128);
        self.write_signed_part(&mut w);
        Digest::of(domains::DELTA, &[w.as_slice()])
    }

    /// Append the part the generation ID covers.
    fn write_signed_part(&self, w: &mut Writer) {
        self.header.write(w);
        self.op.write(w);
        w.option(self.admin_id.as_ref(), |w, id| w.raw(&id.0));
        w.raw(&self.keeper_id.0);
    }

    /// Encode the change. A proposal without the keeper signature encodes
    /// with a zero flag in place of it.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(
            HEADER_BYTES + limits::MACHINE_RECORD_MIN_BYTES + 3 * SIGNATURE_BYTES + 64,
        );
        self.write_signed_part(&mut w);
        w.option(self.subject_sig.as_ref(), |w, s| s.write(w));
        w.option(self.admin_sig.as_ref(), |w, s| s.write(w));
        w.option(self.keeper_sig.as_ref(), |w, s| s.write(w));
        w.into_bytes()
    }

    /// Decode a change or proposal and check that the signer fields match
    /// what the operation requires.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for non-canonical bytes, an oversize change, a wrong
    /// object type, or signer fields that do not fit the operation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > limits::MAX_DELTA_BYTES {
            return Err(DecodeError::OverLimit("change bytes"));
        }
        let mut r = Reader::new(bytes);
        let header = Header::read(&mut r)?;
        if header.object_type != ObjectType::Delta {
            return Err(DecodeError::InvalidValue("object type"));
        }
        let op = Operation::read(&mut r)?;
        let admin_id = r.option(|r| r.array().map(AdminId))?;
        let keeper_id = DelegationId(r.array()?);
        let subject_sig = r.option(RawSignature::read)?;
        let admin_sig = r.option(RawSignature::read)?;
        let keeper_sig = r.option(RawSignature::read)?;
        r.finish()?;
        if admin_id.is_some() != op.needs_admin() || admin_sig.is_some() != op.needs_admin() {
            return Err(DecodeError::InvalidValue("admin signer"));
        }
        if subject_sig.is_some() != op.needs_subject_proof() {
            return Err(DecodeError::InvalidValue("possession proof"));
        }
        if header.generation == 0 {
            return Err(DecodeError::InvalidValue("change generation"));
        }
        Ok(Self {
            header,
            op,
            admin_id,
            keeper_id,
            subject_sig,
            admin_sig,
            keeper_sig,
        })
    }
}

/// The digest a verifier pins for genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisPin {
    /// Deployment ID.
    pub deployment: DeploymentId,
    /// Genesis digest.
    pub digest: Digest,
}

/// Generation zero: the full initial state, signed by every admin in it and
/// by the keeper.
#[derive(Debug, Clone)]
pub struct Genesis {
    /// The initial state; its head is the genesis digest.
    pub state: RosterState,
    /// One signature per admin, in admin ID order.
    pub admin_sigs: Vec<RawSignature>,
    /// The keeper's signature.
    pub keeper_sig: RawSignature,
}

impl Genesis {
    /// Compute the genesis digest and canonical signed bytes of `state`.
    pub(crate) fn signed_part(state: &RosterState) -> (Digest, Vec<u8>) {
        let header = Header {
            deployment: state.deployment,
            generation: 0,
            parent: Digest::ZERO,
            object_type: ObjectType::Genesis,
        };
        let mut w = Writer::with_capacity(HEADER_BYTES + state.body_size_hint());
        header.write(&mut w);
        state.write_body(&mut w);
        let digest = Digest::of(domains::GENESIS, &[w.as_slice()]);
        (digest, w.into_bytes())
    }

    /// Encode genesis with its signatures.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let (_, bytes) = Self::signed_part(&self.state);
        let mut w =
            Writer::with_capacity(bytes.len() + (self.admin_sigs.len() + 1) * SIGNATURE_BYTES);
        w.raw(&bytes);
        for sig in &self.admin_sigs {
            sig.write(&mut w);
        }
        self.keeper_sig.write(&mut w);
        w.into_bytes()
    }

    /// Decode and verify genesis against its out-of-band pin.
    ///
    /// # Errors
    ///
    /// [`RosterError::PinMismatch`] when the digest or deployment differs,
    /// any decode error, or a signature error.
    pub fn verify(bytes: &[u8], pin: &GenesisPin) -> Result<RosterState, RosterError> {
        if bytes.len() > limits::MAX_SNAPSHOT_BYTES {
            return Err(DecodeError::OverLimit("genesis bytes").into());
        }
        let mut r = Reader::new(bytes);
        let header = Header::read(&mut r)?;
        if header.object_type != ObjectType::Genesis {
            return Err(RosterError::WrongObjectType);
        }
        if header.generation != 0 || header.parent != Digest::ZERO {
            return Err(DecodeError::InvalidValue("genesis header").into());
        }
        if header.deployment != pin.deployment {
            return Err(RosterError::PinMismatch);
        }
        // Hash before decoding (#763 F7): a genesis that does not match the
        // pin costs one SHA-512 pass, not a full decode and index build.
        // The body ends where the signatures start: one per admin plus the
        // keeper's, and the admin count sits at a fixed offset (after the
        // header and the 8-byte last-accepted time).
        let admin_count = bytes
            .get(HEADER_BYTES + 8..HEADER_BYTES + 10)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
            .ok_or(DecodeError::Truncated)?;
        let signed_len = bytes
            .len()
            .checked_sub((admin_count + 1) * SIGNATURE_BYTES)
            .filter(|&len| len >= HEADER_BYTES + 10)
            .ok_or(DecodeError::Truncated)?;
        let digest = Digest::of(domains::GENESIS, &[&bytes[..signed_len]]);
        if digest != pin.digest {
            return Err(RosterError::PinMismatch);
        }
        let mut body = Reader::new(&bytes[HEADER_BYTES..signed_len]);
        let mut state = RosterState::read_body(&mut body, header.deployment, 0, Digest::ZERO)?;
        body.finish()?;
        let mut r = Reader::new(&bytes[signed_len..]);
        let mut admin_sigs = Vec::with_capacity(state.admins.len());
        for _ in 0..state.admins.len() {
            admin_sigs.push(RawSignature::read(&mut r)?);
        }
        let keeper_sig = RawSignature::read(&mut r)?;
        r.finish()?;
        for (admin, sig) in state.admins.values().zip(&admin_sigs) {
            verify_with(
                &admin.key,
                contexts::GENESIS,
                &digest.0,
                sig,
                "genesis admin",
            )?;
        }
        verify_with(
            &state.keeper().key,
            contexts::GENESIS,
            &digest.0,
            &keeper_sig,
            "genesis keeper",
        )?;
        state.head = digest;
        Ok(state)
    }
}

/// The pin a peer keeps for its newest verified generation.
///
/// `state_digest` authenticates a checkpoint of the state at that head, so a
/// peer can reload its own state from disk, or a new peer can start from a
/// checkpoint whose pin it received out of band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    /// Deployment ID.
    pub deployment: DeploymentId,
    /// Generation of the head.
    pub generation: u64,
    /// Digest of the head.
    pub head: Digest,
    /// Digest of the checkpoint encoding of the state at that head.
    pub state_digest: Digest,
}

impl Pin {
    /// Encoded size.
    pub const BYTES: usize = 4 + 32 + 8 + 64 + 64;

    /// Encode the pin.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(Self::BYTES);
        w.raw(&FORMAT_MARKER);
        w.raw(&self.deployment.0);
        w.u64(self.generation);
        w.raw(&self.head.0);
        w.raw(&self.state_digest.0);
        w.into_bytes()
    }

    /// Decode a pin.
    ///
    /// # Errors
    ///
    /// Any decode error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.array::<4>()? != FORMAT_MARKER {
            return Err(DecodeError::WrongFormat);
        }
        let pin = Self {
            deployment: DeploymentId(r.array()?),
            generation: r.u64()?,
            head: Digest(r.array()?),
            state_digest: Digest(r.array()?),
        };
        r.finish()?;
        Ok(pin)
    }
}

/// Full state at a committed head, authenticated only by a pin.
pub struct Checkpoint;

impl Checkpoint {
    /// Encode `state` as a checkpoint and return the bytes with their pin.
    /// Costs one SHA-512 pass over the snapshot.
    #[must_use]
    pub fn encode(state: &RosterState) -> (Vec<u8>, Pin) {
        let header = Header {
            deployment: state.deployment,
            generation: state.generation,
            parent: state.head,
            object_type: ObjectType::Checkpoint,
        };
        let mut w = Writer::with_capacity(HEADER_BYTES + state.body_size_hint());
        header.write(&mut w);
        state.write_body(&mut w);
        let bytes = w.into_bytes();
        let state_digest = Digest::of(domains::CHECKPOINT, &[&bytes]);
        let pin = Pin {
            deployment: state.deployment,
            generation: state.generation,
            head: state.head,
            state_digest,
        };
        (bytes, pin)
    }

    /// Decode a checkpoint that must match `pin` exactly. A fresh
    /// signature over a conflicting snapshot can never pass: only the pin
    /// authenticates it.
    ///
    /// # Errors
    ///
    /// [`RosterError::PinMismatch`] when the digest, deployment, generation
    /// or head differs, or any decode error.
    pub fn verify(bytes: &[u8], pin: &Pin) -> Result<RosterState, RosterError> {
        if bytes.len() > limits::MAX_SNAPSHOT_BYTES {
            return Err(DecodeError::OverLimit("checkpoint bytes").into());
        }
        if Digest::of(domains::CHECKPOINT, &[bytes]) != pin.state_digest {
            return Err(RosterError::PinMismatch);
        }
        let mut r = Reader::new(bytes);
        let header = Header::read(&mut r)?;
        if header.object_type != ObjectType::Checkpoint {
            return Err(RosterError::WrongObjectType);
        }
        if header.deployment != pin.deployment
            || header.generation != pin.generation
            || header.parent != pin.head
        {
            return Err(RosterError::PinMismatch);
        }
        let state =
            RosterState::read_body(&mut r, header.deployment, header.generation, header.parent)?;
        r.finish()?;
        Ok(state)
    }
}
