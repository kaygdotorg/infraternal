//! Building and signing roster objects: genesis and change proposals.
//!
//! The flow for an admin change:
//!
//! 1. the admin device calls [`propose`] with the current verified state,
//!    the operation and its unlocked [`AdminSigner`]; a new key's holder
//!    adds its possession proof ([`prove_possession`]) first;
//! 2. the proposal goes to the roster keeper, which checks it against the
//!    head and countersigns it ([`crate::keeper`]);
//! 3. peers verify the ordered change with [`crate::Verifier::offer`].
//!
//! A person signs the same way through [`propose_as_person`]. A host
//! rotating its own keys signs with its current identity key through
//! [`propose_rotation`]; tags are set with [`propose_host_tags`] (admin) or
//! [`propose_host_tags_as_person`] (owner, plain tags only).

use crate::admin::{AdminSigner, SignError};
use crate::error::RosterError;
use crate::ids::{DelegationId, DeploymentId};
use crate::object::{
    Approver, Delta, Genesis, GenesisPin, Header, ObjectType, Operation, RawSignature, contexts,
    possession_context, possession_statement,
};
use crate::person::PersonSigner;
use crate::record::{AdminRecord, CompositeKey, Delegation, MachineRecord, Role};
use crate::roles::{HostKeyRotation, SetHostTags};
use crate::state::RosterState;

/// A service key held by the process that runs a role (keeper, permit
/// publisher). The secret is wiped on drop.
pub struct RoleKey {
    /// The delegation this key serves.
    pub delegation_id: DelegationId,
    /// The composite key.
    pub secret: infraternal_sig::SecretKey,
}

impl RoleKey {
    /// Generate a fresh role key with a random delegation ID.
    ///
    /// # Errors
    ///
    /// [`SignError::Failed`] when the OS random source fails.
    pub fn generate() -> Result<Self, SignError> {
        Ok(Self {
            delegation_id: DelegationId::random().map_err(|_| SignError::Failed)?,
            secret: infraternal_sig::SecretKey::generate().map_err(|_| SignError::Failed)?,
        })
    }

    /// The delegation record for this key.
    #[must_use]
    pub fn delegation(&self, role: Role, epoch: u64) -> Delegation {
        Delegation {
            role,
            delegation_id: self.delegation_id,
            epoch,
            key: CompositeKey::from_public(self.secret.public_key()),
        }
    }

    /// Sign under a fixed context.
    ///
    /// # Errors
    ///
    /// [`SignError::Failed`] when signing fails.
    pub fn sign(&self, context: &str, message: &[u8]) -> Result<RawSignature, SignError> {
        self.secret
            .sign(context, message)
            .map(|s| RawSignature::from_sig(&s))
            .map_err(|_| SignError::Failed)
    }
}

/// Assembles generation zero.
pub struct GenesisBuilder {
    /// The state being assembled.
    state: RosterState,
}

impl GenesisBuilder {
    /// Start a genesis for `deployment`.
    #[must_use]
    pub fn new(deployment: DeploymentId) -> Self {
        Self {
            state: RosterState::empty(deployment),
        }
    }

    /// Add an administrator key. Each admin signs the genesis.
    #[must_use]
    pub fn admin(mut self, record: AdminRecord) -> Self {
        self.state.admins.insert(record.admin_id, record);
        self
    }

    /// Add a delegation (exactly one keeper is required).
    #[must_use]
    pub fn delegation(mut self, delegation: Delegation) -> Self {
        self.state
            .delegations
            .insert(delegation.delegation_id, delegation);
        self
    }

    /// Add a machine whose possession the caller has already checked (see
    /// [`crate::cutover`]).
    #[must_use]
    pub fn machine(mut self, record: MachineRecord) -> Self {
        self.state.insert_machine(record);
        self
    }

    /// The digest admins and the keeper will sign, after checking every
    /// invariant. Show this to each admin before they sign.
    ///
    /// # Errors
    ///
    /// The invariant or limit the assembled state breaks.
    pub fn pin(&self) -> Result<GenesisPin, RosterError> {
        self.check()?;
        let (digest, _) = Genesis::signed_part(&self.state);
        Ok(GenesisPin {
            deployment: self.state.deployment,
            digest,
        })
    }

    /// Check invariants, limits and every key's encoding.
    fn check(&self) -> Result<(), RosterError> {
        if self.state.machines.len() > crate::limits::MAX_MACHINES {
            return Err(RosterError::OverLimit("hosts"));
        }
        if self.state.admins.len() > crate::limits::MAX_ADMINS {
            return Err(RosterError::OverLimit("admins"));
        }
        if self.state.delegations.len() > crate::limits::MAX_DELEGATIONS {
            return Err(RosterError::OverLimit("delegations"));
        }
        // The indexes collapse duplicates, so a count mismatch means two
        // records shared an installation ID, identity key or WireGuard key.
        if self.state.by_identity.len() != self.state.machines.len()
            || self.state.by_mldsa.len() != self.state.machines.len()
        {
            return Err(RosterError::Refused("duplicate host identity key"));
        }
        let with_wireguard = self
            .state
            .machines
            .values()
            .filter(|m| m.wireguard_key.is_some())
            .count();
        if self.state.by_wireguard.len() != with_wireguard {
            return Err(RosterError::Refused("duplicate WireGuard key"));
        }
        for machine in self.state.machines.values() {
            machine.check_fields()?;
            machine.identity_key.parse()?;
        }
        for admin in self.state.admins.values() {
            admin.key.parse()?;
        }
        for delegation in self.state.delegations.values() {
            delegation.key.parse()?;
        }
        self.state.check_invariants()
    }

    /// One genesis signature per admin record, in admin ID order, each by
    /// the matching signer in `admins`.
    fn admin_signatures(
        &self,
        admins: &[&dyn AdminSigner],
        digest: &crate::ids::Digest,
    ) -> Result<Vec<RawSignature>, RosterError> {
        let mut admin_sigs = Vec::with_capacity(self.state.admins.len());
        for record in self.state.admins.values() {
            let signer = admins
                .iter()
                .find(|s| s.admin_id() == record.admin_id && s.public_key() == record.key)
                .ok_or(RosterError::Signature(
                    "genesis needs every admin's signature",
                ))?;
            admin_sigs.push(
                signer
                    .sign(contexts::GENESIS, &digest.0)
                    .map_err(|_| RosterError::Signature("admin could not sign genesis"))?,
            );
        }
        Ok(admin_sigs)
    }

    /// Sign genesis with every admin, but not the keeper: what an admin's
    /// device sends the server's keeper in the production ceremony
    /// ([`crate::ceremony`]). Returns the signed part followed by the admin
    /// signatures, and the pin the keeper's countersignature will match.
    ///
    /// # Errors
    ///
    /// As [`GenesisBuilder::sign`], without the keeper checks.
    pub fn sign_admins(
        self,
        admins: &[&dyn AdminSigner],
    ) -> Result<(Vec<u8>, GenesisPin), RosterError> {
        self.check()?;
        let (digest, signed) = Genesis::signed_part(&self.state);
        let admin_sigs = self.admin_signatures(admins, &digest)?;
        let mut w = crate::codec::Writer::with_capacity(
            signed.len() + admin_sigs.len() * infraternal_sig::SIGNATURE_BYTES,
        );
        w.raw(&signed);
        for sig in &admin_sigs {
            sig.write(&mut w);
        }
        Ok((
            w.into_bytes(),
            GenesisPin {
                deployment: self.state.deployment,
                digest,
            },
        ))
    }

    /// Sign genesis with every admin (in admin ID order) and the keeper.
    ///
    /// # Errors
    ///
    /// [`RosterError::Signature`] when a signer is missing, does not match
    /// the admin set, or fails; or an invariant error.
    pub fn sign(
        self,
        admins: &[&dyn AdminSigner],
        keeper: &RoleKey,
    ) -> Result<Genesis, RosterError> {
        self.check()?;
        let (digest, _) = Genesis::signed_part(&self.state);
        let admin_sigs = self.admin_signatures(admins, &digest)?;
        let current = self.state.keeper();
        if current.delegation_id != keeper.delegation_id
            || current.key != CompositeKey::from_public(keeper.secret.public_key())
        {
            return Err(RosterError::Signature("genesis keeper key does not match"));
        }
        let keeper_sig = keeper
            .sign(contexts::GENESIS, &digest.0)
            .map_err(|_| RosterError::Signature("keeper could not sign genesis"))?;
        let mut state = self.state;
        state.head = digest;
        Ok(Genesis {
            state,
            admin_sigs,
            keeper_sig,
        })
    }
}

/// Sign the possession statement for `op` with the new key's secret.
///
/// # Errors
///
/// [`RosterError::Refused`] when `op` adds no key, or
/// [`RosterError::Signature`] when signing fails.
pub fn prove_possession(
    deployment: &DeploymentId,
    op: &Operation,
    secret: &infraternal_sig::SecretKey,
) -> Result<RawSignature, RosterError> {
    let (Some(statement), Some(context)) =
        (possession_statement(deployment, op), possession_context(op))
    else {
        return Err(RosterError::Refused("operation adds no key"));
    };
    secret
        .sign(context, &statement.0)
        .map(|s| RawSignature::from_sig(&s))
        .map_err(|_| RosterError::Signature("possession proof failed"))
}

/// Build an admin-signed proposal for the next generation. The keeper adds
/// its countersignature before peers accept it.
///
/// The proposal is checked against `state` first, so an admin never signs a
/// change the roster would refuse.
///
/// # Errors
///
/// The rule that refuses the change, or a signing error.
pub fn propose(
    state: &RosterState,
    op: Operation,
    admin: &dyn AdminSigner,
    subject_sig: Option<RawSignature>,
) -> Result<Delta, RosterError> {
    if !op.needs_approver() {
        return Err(RosterError::Refused("setup claims are built by the keeper"));
    }
    let approver = Approver::Admin(admin.admin_id());
    signed_proposal(state, op, approver, subject_sig, |context, digest| {
        admin.sign(context, digest)
    })
}

/// Build a proposal approved by a person's own roster key, for a change to a
/// host their account owns: adding it, removing it (R1-N (b), kayg F1) or
/// replacing its key (kayg F2). The keeper adds its countersignature before
/// peers accept it.
///
/// Like [`propose`], every rule is checked against `state` before the
/// person is asked to sign, so a person never signs a change the roster
/// would refuse.
///
/// # Errors
///
/// [`RosterError::Refused`] for an operation a person may not approve or a
/// host of another account, [`RosterError::Signature`] when the person has
/// no key in the roster, or a signing error.
pub fn propose_as_person(
    state: &RosterState,
    op: Operation,
    person: &dyn PersonSigner,
    subject_sig: Option<RawSignature>,
) -> Result<Delta, RosterError> {
    if !op.person_may_sign() {
        return Err(RosterError::Refused(
            "a person's key approves only changes to their own hosts",
        ));
    }
    let approver = Approver::Person(person.account_id());
    signed_proposal(state, op, approver, subject_sig, |context, digest| {
        person.sign(context, digest)
    })
}

/// Build an admin-signed proposal that replaces every tag on one host
/// (operation 15). An admin may set any tags; when the set gives the host a
/// role it did not hold, `set.capability_report` must name the report the
/// admin looked at.
///
/// # Errors
///
/// As [`propose`].
pub fn propose_host_tags(
    state: &RosterState,
    set: SetHostTags,
    admin: &dyn AdminSigner,
) -> Result<Delta, RosterError> {
    propose(state, Operation::SetHostTags(set), admin, None)
}

/// Build a proposal, approved by the owner's person key, that replaces the
/// plain tags on one of their hosts (operation 15). The role tags must stay
/// exactly as they are: only admins assign roles (owner Q2, 2026-12-10).
///
/// # Errors
///
/// As [`propose_as_person`]; [`RosterError::Refused`] when the role tags
/// would change.
pub fn propose_host_tags_as_person(
    state: &RosterState,
    set: SetHostTags,
    person: &dyn PersonSigner,
) -> Result<Delta, RosterError> {
    propose_as_person(state, Operation::SetHostTags(set), person, None)
}

/// Build a host's proposal to rotate its own keys (operation 16).
///
/// `current` is the identity secret the roster holds for the host now: it
/// approves the change under [`crate::roles::HOST_CHANGE_CONTEXT`]. `new`
/// is the secret of `rotation.identity_key`: it proves possession over
/// [`HostKeyRotation::possession_statement`]. Set `rotation.accepted_at` to
/// the host's current time; the keeper refuses it outside
/// [`crate::roles::ROTATION_CLOCK_SKEW_SECS`] of its clock and refuses a
/// second rotation of the host within
/// [`crate::roles::ROTATION_MIN_INTERVAL_SECS`].
///
/// # Errors
///
/// The rule that refuses the change (the host is not live, a key is in use
/// or retired), or [`RosterError::Signature`] when either signature fails.
pub fn propose_rotation(
    state: &RosterState,
    rotation: HostKeyRotation,
    current: &infraternal_sig::SecretKey,
    new: &infraternal_sig::SecretKey,
) -> Result<Delta, RosterError> {
    let approver = Approver::Host(rotation.installation_id);
    let op = Operation::RotateHostKey(rotation);
    let proof = prove_possession(&state.deployment(), &op, new)?;
    signed_proposal(state, op, approver, Some(proof), |context, digest| {
        current
            .sign(context, digest)
            .map(|s| RawSignature::from_sig(&s))
            .map_err(|_| SignError::Failed)
    })
}

/// Build the proposal for `approver`, sign its generation ID with `sign`
/// under the approver's context, and check it against `state`.
fn signed_proposal(
    state: &RosterState,
    op: Operation,
    approver: Approver,
    subject_sig: Option<RawSignature>,
    sign: impl FnOnce(&str, &[u8]) -> Result<RawSignature, SignError>,
) -> Result<Delta, RosterError> {
    let mut delta = Delta {
        header: Header {
            deployment: state.deployment(),
            generation: state.generation().saturating_add(1),
            parent: state.head(),
            object_type: ObjectType::Delta,
        },
        op,
        approver: Some(approver),
        keeper_id: state.keeper().delegation_id,
        subject_sig,
        approver_sig: None,
        keeper_sig: None,
    };
    // Every rule first: a change the roster would refuse is never put in
    // front of the person or admin, whose signing may be a passkey prompt.
    crate::apply::check_unsigned(state, &delta)?;
    let digest = delta.digest();
    delta.approver_sig = Some(
        sign(approver.context(), &digest.0)
            .map_err(|_| RosterError::Signature("approver could not sign"))?,
    );
    // The signer's output is checked too, so a faulty signer never yields a
    // proposal peers would refuse.
    crate::apply::check_change(state, &delta, &digest)?;
    Ok(delta)
}
