//! The three signed or pinned roster objects: genesis, change and checkpoint.
//!
//! Every object starts with the same [`Header`]: a format marker, the
//! deployment ID, the generation, the parent digest and an object type.
//!
//! | Object | Authenticated by |
//! | --- | --- |
//! | [`Genesis`] | its digest, pinned out of band, plus a signature from every admin and the keeper in it (proof that each holds its key) |
//! | [`Delta`] | one approver signature, from an admin, from a person for their own hosts only, or from a host for its own key rotation only (none for a setup claim); the keeper countersignature; and a possession proof from any new key |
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
use crate::record::{
    AdminRecord, Delegation, MachineRecord, PersonRecord, SIGNATURE_BYTES, SetupPolicy,
};
use crate::roles::{HostKeyRotation, SetHostTags};
use crate::state::RosterState;

/// Four-byte marker at the start of every roster object, version 2.
///
/// Version 2 (#580, R1-N (b)) gives every host an owner account and adds
/// person signing keys. Version 1 objects are refused outright: there is no
/// compatibility path (D433).
pub const FORMAT_MARKER: [u8; 4] = *b"IFR2";
/// Encoded header size.
pub const HEADER_BYTES: usize = 4 + 32 + 8 + 64 + 1;

/// D434 signature contexts, one per role. Each is fixed at the verifier.
pub mod contexts {
    /// Admins and keeper signing the genesis digest.
    pub const GENESIS: &str = "infraternal/roster/genesis/v1";
    /// An admin approving one change.
    pub const CHANGE: &str = "infraternal/roster/change/v1";
    /// A person approving a change to a host they own (R1-N (b)). Its own
    /// context, so an admin approval and a person approval never verify as
    /// each other.
    pub const PERSON_CHANGE: &str = "infraternal/roster/change/person/v1";
    /// The keeper ordering one change (one child per parent).
    pub const ORDER: &str = "infraternal/roster/order/v1";
    /// A new machine key proving possession.
    pub const MACHINE_POSSESSION: &str = "infraternal/roster/possession/machine/v1";
    /// A new admin key proving possession.
    pub const ADMIN_POSSESSION: &str = "infraternal/roster/possession/admin/v1";
    /// A new person key proving possession.
    pub const PERSON_POSSESSION: &str = "infraternal/roster/possession/person/v1";
    /// A host's new identity key proving itself in a key replacement.
    pub const MACHINE_REPLACEMENT_POSSESSION: &str =
        "infraternal/roster/possession/machine-replacement/v1";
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
    /// Checkpoint state digest. The version names the roster rules a
    /// checkpoint was computed under, not only its encoding: a checkpoint is
    /// a state the rules produced, and a peer reloading it trusts that state
    /// without replaying the changes. When the rules change what a signed
    /// change does to the state, the same signed head yields a different
    /// state, so the version goes up and every older pin stops matching
    /// (`Checkpoint::verify` returns `PinMismatch`). A peer then rebuilds its
    /// state by a trusted replay from genesis, or re-pairs.
    ///
    /// - v1: up to #951 A4′.
    /// - v2: #951 A4″. Kept devices change owner on `RemoveAccount` (D531),
    ///   and a setup claim never carries a `WireGuard` key. A v1 checkpoint
    ///   taken after a removal keeps the old owner, and one taken after a
    ///   keyed claim keeps its key, while a replay of the same changes does
    ///   neither (Astra review of A4″, P2).
    pub const CHECKPOINT: &[u8] = b"infraternal roster checkpoint digest v2";
    /// Possession statement for a machine record.
    pub const MACHINE: &[u8] = b"infraternal roster machine possession v1";
    /// Possession statement for an admin record.
    pub const ADMIN: &[u8] = b"infraternal roster admin possession v1";
    /// Possession statement for a person record.
    pub const PERSON: &[u8] = b"infraternal roster person possession v1";
    /// Possession statement of a host's replacement key.
    pub const MACHINE_REPLACEMENT: &[u8] = b"infraternal roster machine replacement v1";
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
    pub(crate) fn write(&self, w: &mut Writer) {
        w.raw(&self.0[..]);
    }

    /// Read raw bytes.
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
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
    /// Remove every administrator key of one account, and its person key.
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
    /// Add a person's signing key (admin approved, the key proves itself).
    AddPerson(PersonRecord),
    /// Remove a person's signing key and retire it.
    RemovePerson(AccountId),
    /// Give a live host new keys under the same installation ID, after a
    /// reinstall or a lost disk (kayg F2, 2026-12-09). The new identity key
    /// proves itself; the old identity and `WireGuard` keys retire for good.
    ReplaceMachineKey(MachineKeyReplacement),
    /// Replace every tag on one live host (U5, #801). An admin may set any
    /// tags; the host's owner, through their person key, only when the role
    /// tags stay as they were (owner Q2, 2026-12-10).
    SetHostTags(SetHostTags),
    /// A host replacing its own keys with its old identity key still in
    /// hand (U5, #801). Only that host approves it ([`Approver::Host`]).
    RotateHostKey(HostKeyRotation),
}

/// New keys for a host that keeps its installation ID. Everything else in
/// its record (owner, kind, mode, mesh addresses, tags) stays as it was, so
/// its name and access rules carry over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineKeyReplacement {
    /// The live host whose keys change.
    pub installation_id: InstallationId,
    /// The new composite identity key, never used or retired before.
    pub identity_key: crate::record::CompositeKey,
    /// The new `WireGuard` key, or none when the host leaves the mesh.
    pub wireguard_key: Option<[u8; 32]>,
}

impl MachineKeyReplacement {
    /// Append the canonical encoding.
    pub fn write(&self, w: &mut Writer) {
        w.raw(&self.installation_id.0);
        self.identity_key.write(w);
        w.option(self.wireguard_key.as_ref(), |w, k| w.raw(k));
    }

    /// Read one replacement.
    ///
    /// # Errors
    ///
    /// Any [`DecodeError`] for non-canonical input.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            installation_id: InstallationId(r.array()?),
            identity_key: crate::record::CompositeKey::read(r)?,
            wireguard_key: r.option(Reader::array::<32>)?,
        })
    }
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

/// Who approved a change: an admin key, a person's key for a change to a
/// host their account owns, or a host's own identity key for its key
/// rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approver {
    /// An administrator device key; may approve every operation that needs
    /// an approver, except a host's own key rotation.
    Admin(AdminId),
    /// A person's roster key; may approve only [`Operation::person_may_sign`]
    /// operations on hosts its account owns.
    Person(AccountId),
    /// A live host, signing with the identity key its record holds in the
    /// parent state (role byte [`crate::roles::HOST_APPROVER`]). It approves
    /// exactly one thing: [`Operation::RotateHostKey`] for its own ID. The
    /// record must be of kind [`crate::record::MachineKind::Host`]; a device
    /// record named here is refused, because a device's key approves nothing.
    Host(InstallationId),
}

impl Approver {
    /// Append the canonical encoding: a role byte, then the ID.
    fn write(&self, w: &mut Writer) {
        match self {
            Self::Admin(id) => {
                w.u8(1);
                w.raw(&id.0);
            }
            Self::Person(id) => {
                w.u8(2);
                w.raw(&id.0);
            }
            Self::Host(id) => {
                w.u8(crate::roles::HOST_APPROVER);
                w.raw(&id.0);
            }
        }
    }

    /// Read one approver.
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            1 => Self::Admin(AdminId(r.array()?)),
            2 => Self::Person(AccountId(r.array()?)),
            crate::roles::HOST_APPROVER => Self::Host(InstallationId(r.array()?)),
            _ => return Err(DecodeError::InvalidValue("approver")),
        })
    }

    /// The signature context this approver signs under.
    #[must_use]
    pub fn context(&self) -> &'static str {
        match self {
            Self::Admin(_) => contexts::CHANGE,
            Self::Person(_) => contexts::PERSON_CHANGE,
            Self::Host(_) => crate::roles::HOST_CHANGE_CONTEXT,
        }
    }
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
            Self::AddPerson(_) => 12,
            Self::RemovePerson(_) => 13,
            Self::ReplaceMachineKey(_) => 14,
            Self::SetHostTags(_) => crate::roles::SET_HOST_TAGS_OP,
            Self::RotateHostKey(_) => crate::roles::ROTATE_HOST_KEY_OP,
        }
    }

    /// True when an approver (an admin, or a person where
    /// [`Operation::person_may_sign`] allows) must sign the change. A setup
    /// claim or offline removal uses the administrator signature on the
    /// policy instead.
    #[must_use]
    pub fn needs_approver(&self) -> bool {
        !matches!(
            self,
            Self::ClaimSetupUse(_) | Self::RemoveOfflineSetupMachine(_)
        )
    }

    /// True when a person's own key may approve this operation, for a host
    /// their account owns (R1-N (b); removal: kayg F1, key replacement:
    /// kayg F2, both 2026-12-09; plain tags: owner Q2, 2026-12-10, with the
    /// role tags unchanged). Every other operation needs an admin, except a
    /// key rotation, which only the host itself approves.
    #[must_use]
    pub fn person_may_sign(&self) -> bool {
        matches!(
            self,
            Self::AddMachine(_)
                | Self::RemoveMachine(_)
                | Self::ReplaceMachineKey(_)
                | Self::SetHostTags(_)
        )
    }

    /// True when only the host itself may approve this operation
    /// ([`Approver::Host`]); no admin or person can.
    #[must_use]
    pub fn host_signs(&self) -> bool {
        matches!(self, Self::RotateHostKey(_))
    }

    /// True when the change carries a possession proof from a new key.
    #[must_use]
    pub fn needs_subject_proof(&self) -> bool {
        matches!(
            self,
            Self::AddMachine(_)
                | Self::AddAdmin(_)
                | Self::AddPerson(_)
                | Self::ReplaceMachineKey(_)
                | Self::RotateHostKey(_)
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
            Self::RemoveAccount(id) | Self::RemovePerson(id) => w.raw(&id.0),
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
            Self::AddPerson(record) => record.write(w),
            Self::ReplaceMachineKey(replacement) => replacement.write(w),
            Self::SetHostTags(set) => set.write(w),
            Self::RotateHostKey(rotation) => rotation.write(w),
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
            12 => Self::AddPerson(PersonRecord::read(r)?),
            13 => Self::RemovePerson(AccountId(r.array()?)),
            14 => Self::ReplaceMachineKey(MachineKeyReplacement::read(r)?),
            crate::roles::SET_HOST_TAGS_OP => Self::SetHostTags(SetHostTags::read(r)?),
            crate::roles::ROTATE_HOST_KEY_OP => Self::RotateHostKey(HostKeyRotation::read(r)?),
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
        Operation::AddPerson(record) => Some(Digest::of(
            domains::PERSON,
            &[&deployment.0, &record.to_bytes()],
        )),
        // Binds the installation ID, so a proof for one host's new key
        // never admits that key under another host.
        Operation::ReplaceMachineKey(replacement) => {
            let mut w = Writer::with_capacity(16 + crate::record::COMPOSITE_KEY_BYTES + 33);
            replacement.write(&mut w);
            Some(Digest::of(
                domains::MACHINE_REPLACEMENT,
                &[&deployment.0, w.as_slice()],
            ))
        }
        // The rotation statement lives with its payload (frozen contract
        // §3): deployment plus the whole payload, so a proof never moves to
        // another host, key or time.
        Operation::RotateHostKey(rotation) => Some(rotation.possession_statement(deployment)),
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

/// The context a possession proof for `op` is signed under, or `None` for
/// an operation that adds no key (the same operations for which
/// [`possession_statement`] is `None`).
#[must_use]
pub fn possession_context(op: &Operation) -> Option<&'static str> {
    Some(match op {
        Operation::AddMachine(_) => contexts::MACHINE_POSSESSION,
        Operation::AddAdmin(_) => contexts::ADMIN_POSSESSION,
        Operation::AddPerson(_) => contexts::PERSON_POSSESSION,
        Operation::ReplaceMachineKey(_) => contexts::MACHINE_REPLACEMENT_POSSESSION,
        Operation::RotateHostKey(_) => crate::roles::HOST_ROTATION_POSSESSION_CONTEXT,
        Operation::SetDelegation(_) => contexts::DELEGATION_POSSESSION,
        Operation::ClaimSetupUse(_) => contexts::CLAIM,
        _ => return None,
    })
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
    /// The approving admin or person, for every operation except a setup
    /// claim or offline removal.
    pub approver: Option<Approver>,
    /// The keeper delegation that orders the change.
    pub keeper_id: DelegationId,
    /// Possession proof from the new key, when the operation adds one.
    pub subject_sig: Option<RawSignature>,
    /// The approver's signature over the generation ID, under
    /// [`Approver::context`].
    pub approver_sig: Option<RawSignature>,
    /// The keeper countersignature over the generation ID. `None` only
    /// while a proposal travels from the admin to the keeper.
    pub keeper_sig: Option<RawSignature>,
}

impl Delta {
    /// The generation ID: SHA-512 over header, operation and signer IDs,
    /// including which kind of approver signed, so a signature never moves
    /// from one approver to another.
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
        w.option(self.approver.as_ref(), |w, approver| approver.write(w));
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
        w.option(self.approver_sig.as_ref(), |w, s| s.write(w));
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
        let delta = Self::decode_fields(bytes)?;
        if delta.subject_sig.is_some() != delta.op.needs_subject_proof() {
            return Err(DecodeError::InvalidValue("possession proof"));
        }
        Ok(delta)
    }

    /// Decode the canonical change encoding and check every signer-field
    /// rule except whether a possession proof is present. [`Delta::from_bytes`]
    /// adds that rule for changes; the join-link proposal parser
    /// (`crate::join_link::Proposal::from_bytes`) requires the proof to be
    /// absent instead.
    pub(crate) fn decode_fields(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > limits::MAX_DELTA_BYTES {
            return Err(DecodeError::OverLimit("change bytes"));
        }
        let mut r = Reader::new(bytes);
        let header = Header::read(&mut r)?;
        if header.object_type != ObjectType::Delta {
            return Err(DecodeError::InvalidValue("object type"));
        }
        let op = Operation::read(&mut r)?;
        let approver = r.option(Approver::read)?;
        let keeper_id = DelegationId(r.array()?);
        let subject_sig = r.option(RawSignature::read)?;
        let approver_sig = r.option(RawSignature::read)?;
        let keeper_sig = r.option(RawSignature::read)?;
        r.finish()?;
        if approver.is_some() != op.needs_approver()
            || approver_sig.is_some() != op.needs_approver()
        {
            return Err(DecodeError::InvalidValue("approver"));
        }
        if header.generation == 0 {
            return Err(DecodeError::InvalidValue("change generation"));
        }
        Ok(Self {
            header,
            op,
            approver,
            keeper_id,
            subject_sig,
            approver_sig,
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
