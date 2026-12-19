//! Roster fixtures for tests, benches and proof helpers (feature `test-support`, #1134 S0-a).
//!
//! TEST ONLY. The feature is off by default, no shipped crate turns it on, and only
//! dev-dependencies and the debug-only proof helpers enable it.
//!
//! Generation zero of a roster holds only its administrators and the keeper delegation. Every
//! machine enters later, through one admin-signed `AddMachine` change whose possession proof the
//! machine's own key signed over its exact record. Fixtures follow the same rule, so a test never
//! depends on a genesis that holds a machine:
//!
//! - [`genesis_then_machines`] builds that chain from records and their identity secrets, and
//!   [`genesis_then_proven_machines`] from records and possession proofs a host made itself.
//!   Both return the genesis, its pin, the ordered changes and the verified result
//!   ([`MachineChain`]), so a caller can admit a host with the whole suffix
//!   (`HostPin::admit` takes the changes) or start a verifier from its final checkpoint.
//! - [`raw_state`] and [`raw_checkpoint`] encode a whole state from fields given one by one
//!   ([`RawState`]), byte for byte the way a genesis or a checkpoint carries it. The builder has
//!   no setters for most of these fields (the clock, people, policies, offline admissions, the
//!   retired sets), so a test that needs a signed genesis holding exactly one unusual field
//!   builds it here, with real signatures and a matching pin, and every other field valid.

use std::sync::Arc;

use crate::admin::{AdminSigner, LocalAdminKey};
use crate::build::{GenesisBuilder, RoleKey, propose, prove_possession};
use crate::codec::Writer;
use crate::error::RosterError;
use crate::ids::{AdminId, DelegationId, DeploymentId, Digest, InstallationId, PolicyId};
use crate::object::{
    Delta, GenesisPin, HEADER_BYTES, Header, ObjectType, Operation, Pin, RawSignature, contexts,
    domains,
};
use crate::record::{
    AdminRecord, Delegation, MachineRecord, PersonRecord, Retirement, Role, SetupPolicy,
};
use crate::state::RosterState;
use crate::verify::{Offer, Verifier};

/// An empty genesis followed by one ordered `AddMachine` change per machine, and the verifier
/// that applied them all.
pub struct MachineChain {
    /// The signed generation-zero bytes: the admin and the keeper delegation, no machine.
    pub genesis: Vec<u8>,
    /// The pin of [`MachineChain::genesis`], the anchor a host admits under.
    pub pin: GenesisPin,
    /// The ordered changes, one per machine in the order given, generation 1 first.
    pub changes: Vec<Vec<u8>>,
    /// A verifier that started from the genesis and applied every change.
    pub verifier: Verifier,
}

impl MachineChain {
    /// The changes as the byte slices `HostPin::admit` and `TabRoster::open` take.
    #[must_use]
    pub fn change_slices(&self) -> Vec<&[u8]> {
        self.changes.iter().map(Vec::as_slice).collect()
    }

    /// The verified state after the last change.
    #[must_use]
    pub fn state(&self) -> Arc<RosterState> {
        self.verifier.view()
    }
}

/// A signed generation zero for `deployment` that holds `admin` and `keeper` (as the keeper
/// delegation, epoch 1) and nothing else, with its pin.
///
/// # Errors
///
/// A key that does not encode or a signature that fails.
pub fn empty_genesis(
    deployment: DeploymentId,
    admin: &LocalAdminKey,
    keeper: &RoleKey,
) -> Result<(Vec<u8>, GenesisPin), RosterError> {
    let builder = GenesisBuilder::new(deployment)
        .admin(admin.record())
        .delegation(keeper.delegation(Role::Keeper, 1));
    let pin = builder.pin()?;
    let genesis = builder.sign(&[admin], keeper)?;
    Ok((genesis.to_bytes(), pin))
}

/// [`empty_genesis`], then one `AddMachine` change per machine, each proposed by `admin` on the
/// state the previous one produced and countersigned by `keeper`. Each machine's possession
/// proof is signed with its secret over its exact record, so the proof covers every field the
/// record enters the roster with, tags included.
///
/// # Errors
///
/// A rule that refuses a machine (a key or address already in use, a field rule, a limit), or a
/// signature that fails.
pub fn genesis_then_machines<'k>(
    deployment: DeploymentId,
    admin: &LocalAdminKey,
    keeper: &RoleKey,
    machines: impl IntoIterator<Item = (MachineRecord, &'k infraternal_sig::SecretKey)>,
) -> Result<MachineChain, RosterError> {
    let mut proven = Vec::new();
    for (record, secret) in machines {
        let proof = prove_possession(&deployment, &Operation::AddMachine(record.clone()), secret)?;
        proven.push((record, proof));
    }
    genesis_then_proven_machines(deployment, admin, keeper, proven)
}

/// [`genesis_then_machines`] for machines whose possession proofs were signed elsewhere, for
/// example by a real host's own identity key in a proof helper. Each proof must cover the
/// `AddMachine` statement of exactly its record ([`prove_possession`]).
///
/// # Errors
///
/// As [`genesis_then_machines`]; a proof that does not verify is refused by the proposal check.
pub fn genesis_then_proven_machines(
    deployment: DeploymentId,
    admin: &LocalAdminKey,
    keeper: &RoleKey,
    machines: impl IntoIterator<Item = (MachineRecord, RawSignature)>,
) -> Result<MachineChain, RosterError> {
    let (genesis, pin) = empty_genesis(deployment, admin, keeper)?;
    let mut verifier = Verifier::from_genesis(&genesis, &pin)?;
    let mut changes = Vec::new();
    for (record, proof) in machines {
        // The view is a temporary that is dropped before `offer`, so applying the change
        // never copies the whole state.
        let delta = propose(
            &verifier.view(),
            Operation::AddMachine(record),
            admin,
            Some(proof),
        )?;
        let change = order(delta, keeper)?;
        if verifier.offer(&change)? != Offer::Applied {
            return Err(RosterError::Refused(
                "a fixture change did not apply on its own parent",
            ));
        }
        changes.push(change);
    }
    Ok(MachineChain {
        genesis,
        pin,
        changes,
        verifier,
    })
}

/// Countersign a proposal with `keeper`, as the roster keeper does once it has checked it.
fn order(mut delta: Delta, keeper: &RoleKey) -> Result<Vec<u8>, RosterError> {
    let digest = delta.digest();
    delta.keeper_sig = Some(
        keeper
            .sign(contexts::ORDER, &digest.0)
            .map_err(|_| RosterError::Signature("keeper could not order the change"))?,
    );
    Ok(delta.to_bytes())
}

/// A setup policy as a state carries it: the signed policy, its committed use count and the
/// time of its last use.
#[derive(Debug, Clone)]
pub struct RawPolicy {
    /// The admin-signed policy.
    pub policy: SetupPolicy,
    /// Claims committed under it.
    pub uses: u32,
    /// The latest acceptance time, zero before the first use.
    pub last_use_at: u64,
}

/// The removal permission a state keeps for one live ephemeral machine. `offline_seconds` is a
/// plain number here, so a fixture can also encode the zero a decoder must refuse.
#[derive(Debug, Clone)]
pub struct RawOfflineAdmission {
    /// The admitted machine.
    pub installation_id: InstallationId,
    /// The policy that admitted it.
    pub policy_id: PolicyId,
    /// The earliest start of its offline window.
    pub admitted_at: u64,
    /// The uninterrupted offline interval the policy allows.
    pub offline_seconds: u32,
}

/// Every encoded field of a roster state, given one by one and encoded exactly as listed.
///
/// Nothing is sorted, deduplicated or checked here: the lists are written in the order they
/// hold, so a valid state needs them ascending by ID the way a decoder requires
/// ([`RawState::from_state`] gives that), and a fixture can break exactly one rule on purpose.
/// Fields a state derives (its indexes and the retired key halves) are not encoded and so are
/// not here.
#[derive(Debug, Clone)]
pub struct RawState {
    /// The deployment written into the header.
    pub deployment: DeploymentId,
    /// Highest keeper time recorded by a setup claim or offline removal.
    pub last_accepted_at: u64,
    /// Administrator records, ascending by admin ID for a valid state.
    pub admins: Vec<AdminRecord>,
    /// Delegations, ascending by delegation ID.
    pub delegations: Vec<Delegation>,
    /// Person records with each person's approved host change count, ascending by account.
    pub people: Vec<(PersonRecord, u32)>,
    /// Live machines, ascending by installation ID.
    pub machines: Vec<MachineRecord>,
    /// Active setup policies, ascending by policy ID.
    pub policies: Vec<RawPolicy>,
    /// Offline removal permissions, ascending by installation ID.
    pub offline_admissions: Vec<RawOfflineAdmission>,
    /// Retired installations, ascending by installation ID.
    pub retired_machines: Vec<Retirement>,
    /// Keys hosts held before a key replacement, in commit order.
    pub replaced_machine_keys: Vec<Retirement>,
    /// Retired policy IDs, ascending.
    pub retired_policies: Vec<PolicyId>,
    /// Retired admin IDs, ascending.
    pub retired_admins: Vec<AdminId>,
    /// Retired delegation IDs, ascending.
    pub retired_delegations: Vec<DelegationId>,
    /// Retired signing keys in their 64-byte retired form, ascending.
    pub retired_signing_keys: Vec<[u8; 64]>,
}

impl RawState {
    /// Every encoded field of `state`, in the order its own encoding writes them, so
    /// [`raw_state`] and [`raw_checkpoint`] of the result give the same body bytes as the state.
    /// A fixture starts here from a valid state and changes the one field under test.
    #[must_use]
    pub fn from_state(state: &RosterState) -> Self {
        Self {
            deployment: state.deployment,
            last_accepted_at: state.last_accepted_at,
            admins: state.admins.values().cloned().collect(),
            delegations: state.delegations.values().cloned().collect(),
            people: state
                .people
                .iter()
                .cloned()
                .zip(state.person_changes.iter().copied())
                .collect(),
            machines: state
                .machines
                .values()
                .map(|record| (**record).clone())
                .collect(),
            policies: state
                .policies
                .values()
                .map(|policy| RawPolicy {
                    policy: policy.policy.clone(),
                    uses: policy.uses,
                    last_use_at: policy.last_use_at,
                })
                .collect(),
            offline_admissions: state
                .offline_admissions
                .iter()
                .map(|(id, admission)| RawOfflineAdmission {
                    installation_id: *id,
                    policy_id: admission.policy_id,
                    admitted_at: admission.admitted_at,
                    offline_seconds: admission.offline_seconds.get(),
                })
                .collect(),
            retired_machines: state.retired_machines.values().cloned().collect(),
            replaced_machine_keys: state.replaced_machine_keys.clone(),
            retired_policies: state.retired_policies.iter().copied().collect(),
            retired_admins: state.retired_admins.iter().copied().collect(),
            retired_delegations: state.retired_delegations.iter().copied().collect(),
            retired_signing_keys: state.retired_signing_keys.iter().copied().collect(),
        }
    }

    /// Append the state body: the same fields, widths and order as the roster's own state
    /// encoding (`RosterState::write_body`), taken from the lists as given.
    fn write_body(&self, w: &mut Writer) {
        w.u64(self.last_accepted_at);
        w.u16(count16(self.admins.len()));
        for admin in &self.admins {
            admin.write(w);
        }
        w.u16(count16(self.delegations.len()));
        for delegation in &self.delegations {
            delegation.write(w);
        }
        w.u16(count16(self.people.len()));
        for (person, changes) in &self.people {
            person.write(w);
            w.u32(*changes);
        }
        w.u32(count32(self.machines.len()));
        for machine in &self.machines {
            machine.write(w);
        }
        w.u16(count16(self.policies.len()));
        for policy in &self.policies {
            policy.policy.write(w);
            w.u32(policy.uses);
            w.u64(policy.last_use_at);
        }
        w.u32(count32(self.offline_admissions.len()));
        for admission in &self.offline_admissions {
            w.raw(&admission.installation_id.0);
            w.raw(&admission.policy_id.0);
            w.u64(admission.admitted_at);
            w.u32(admission.offline_seconds);
        }
        w.u32(count32(self.retired_machines.len()));
        for retired in &self.retired_machines {
            retired.write(w);
        }
        w.u32(count32(self.replaced_machine_keys.len()));
        for replaced in &self.replaced_machine_keys {
            replaced.write(w);
        }
        w.u32(count32(self.retired_policies.len()));
        for id in &self.retired_policies {
            w.raw(&id.0);
        }
        w.u32(count32(self.retired_admins.len()));
        for id in &self.retired_admins {
            w.raw(&id.0);
        }
        w.u32(count32(self.retired_delegations.len()));
        for id in &self.retired_delegations {
            w.raw(&id.0);
        }
        w.u32(count32(self.retired_signing_keys.len()));
        for key in &self.retired_signing_keys {
            w.raw(key);
        }
    }

    /// The header for `object_type` at `generation` on `parent`, then the body.
    fn encode(&self, object_type: ObjectType, generation: u64, parent: Digest) -> Vec<u8> {
        let mut w = Writer::with_capacity(HEADER_BYTES + 4096);
        Header {
            deployment: self.deployment,
            generation,
            parent,
            object_type,
        }
        .write(&mut w);
        self.write_body(&mut w);
        w.into_bytes()
    }
}

/// Encode `fields` as a generation-zero roster and sign it the way a real genesis is signed:
/// the genesis digest over the header and body, one signature per admin in the order
/// `fields.admins` lists them (each by the signer in `admins` with the same admin ID and key),
/// then the keeper's. Returns the signed bytes and the pin that matches them.
///
/// Every field is encoded as given and nothing is checked first, so the bytes are exactly what
/// a verifier would receive from a dishonest or broken signer that held these keys.
///
/// # Errors
///
/// [`RosterError::Signature`] when an admin record has no matching signer in `admins`, or a
/// signer fails.
pub fn raw_state(
    fields: &RawState,
    admins: &[&dyn AdminSigner],
    keeper: &RoleKey,
) -> Result<(Vec<u8>, GenesisPin), RosterError> {
    let body = fields.encode(ObjectType::Genesis, 0, Digest::ZERO);
    let digest = Digest::of(domains::GENESIS, &[&body]);
    let mut w = Writer::with_capacity(
        body.len() + (fields.admins.len() + 1) * infraternal_sig::SIGNATURE_BYTES,
    );
    w.raw(&body);
    for record in &fields.admins {
        let signer = admins
            .iter()
            .find(|s| s.admin_id() == record.admin_id && s.public_key() == record.key)
            .ok_or(RosterError::Signature(
                "a raw genesis needs a signer for every admin it lists",
            ))?;
        signer
            .sign(contexts::GENESIS, &digest.0)
            .map_err(|_| RosterError::Signature("admin could not sign the raw genesis"))?
            .write(&mut w);
    }
    keeper
        .sign(contexts::GENESIS, &digest.0)
        .map_err(|_| RosterError::Signature("keeper could not sign the raw genesis"))?
        .write(&mut w);
    Ok((
        w.into_bytes(),
        GenesisPin {
            deployment: fields.deployment,
            digest,
        },
    ))
}

/// Encode `fields` as a checkpoint of the head `head` at `generation`, with the pin that
/// authenticates it. A checkpoint carries no signature: only its pin vouches for it, so this is
/// the whole of what a checkpoint reader is handed.
#[must_use]
pub fn raw_checkpoint(fields: &RawState, generation: u64, head: Digest) -> (Vec<u8>, Pin) {
    let bytes = fields.encode(ObjectType::Checkpoint, generation, head);
    let state_digest = Digest::of(domains::CHECKPOINT, &[&bytes]);
    let pin = Pin {
        deployment: fields.deployment,
        generation,
        head,
        state_digest,
    };
    (bytes, pin)
}

/// A list length as the 16-bit count the encoding carries. A longer list is written as
/// `u16::MAX`, which a decoder then reads as the wrong count, as a broken signer would.
fn count16(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

/// A list length as the 32-bit count the encoding carries, saturating like [`count16`].
fn count32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}
