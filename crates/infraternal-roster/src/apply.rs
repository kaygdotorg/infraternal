//! The rules for one roster change: who may sign it and what it may do.
//!
//! Applying a change is two steps. [`check_change`] verifies the header,
//! the admin signature, any possession proof and every operation rule
//! against the parent state, without touching it. [`commit_change`] then
//! mutates the state and cannot fail, so a refused change never leaves a
//! half-applied state behind. The keeper countersignature is checked
//! separately ([`check_order`]) because the keeper itself runs
//! [`check_change`] on a proposal before it countersigns.

use crate::error::RosterError;
use crate::ids::{Digest, InstallationId};
use crate::limits;
use crate::object::{
    Delta, OfflineSetupRemoval, Operation, SetupClaimOp, contexts, possession_context,
    possession_statement, verify_with,
};
use crate::record::{MachineRecord, Retirement, Role};
use crate::state::{OfflineAdmission, PolicyState, RosterState};

/// Verify everything about `delta` except the keeper countersignature.
///
/// # Errors
///
/// The first rule that refuses the change.
pub(crate) fn check_change(
    state: &RosterState,
    delta: &Delta,
    digest: &Digest,
) -> Result<(), RosterError> {
    let header = &delta.header;
    if header.deployment != state.deployment {
        return Err(RosterError::WrongDeployment);
    }
    if header.generation != state.generation.saturating_add(1) || state.generation == u64::MAX {
        return Err(RosterError::WrongGeneration {
            head: state.generation,
            got: header.generation,
        });
    }
    if header.parent != state.head {
        return Err(RosterError::WrongParent);
    }
    if delta.keeper_id != state.keeper().delegation_id {
        return Err(RosterError::Signature(
            "change names a keeper that is not current",
        ));
    }
    if let (Some(admin_id), Some(sig)) = (&delta.admin_id, &delta.admin_sig) {
        let admin = state
            .admin(admin_id)
            .ok_or(RosterError::Signature("change signed by an unknown admin"))?;
        verify_with(&admin.key, contexts::CHANGE, &digest.0, sig, "admin")?;
    }
    if let Some(statement) = possession_statement(&state.deployment, &delta.op) {
        let key = subject_key(&delta.op);
        let sig = delta
            .subject_sig
            .as_ref()
            .ok_or(RosterError::Signature("missing possession proof"))?;
        verify_with(
            key,
            possession_context(&delta.op),
            &statement.0,
            sig,
            "possession",
        )?;
    }
    check_operation(state, &delta.op, delta.admin_id.as_ref())
}

/// Verify the keeper countersignature on a change already checked.
///
/// # Errors
///
/// [`RosterError::Signature`] when it is missing or does not verify under
/// the parent state's keeper key.
pub(crate) fn check_order(
    state: &RosterState,
    delta: &Delta,
    digest: &Digest,
) -> Result<(), RosterError> {
    let sig = delta.keeper_sig.as_ref().ok_or(RosterError::Signature(
        "change is not ordered by the keeper",
    ))?;
    verify_with(
        &state.keeper().key,
        contexts::ORDER,
        &digest.0,
        sig,
        "keeper",
    )
}

/// The key that must prove possession for an operation that adds one.
fn subject_key(op: &Operation) -> &crate::record::CompositeKey {
    match op {
        Operation::AddMachine(record) => &record.identity_key,
        Operation::ClaimSetupUse(claim) => &claim.record.identity_key,
        Operation::AddAdmin(record) => &record.key,
        Operation::SetDelegation(delegation) => &delegation.key,
        // check_change only asks for operations that add a key.
        _ => unreachable!("possession proof requested for an operation without a new key"),
    }
}

/// Check the rules of one operation against the parent state.
fn check_operation(
    state: &RosterState,
    op: &Operation,
    admin: Option<&crate::ids::AdminId>,
) -> Result<(), RosterError> {
    match op {
        Operation::AddMachine(record) => check_new_machine(state, record),
        Operation::RemoveMachine(id) => check_machine_retirement(state, id),
        Operation::AddAdmin(record) => {
            if state.admins.contains_key(&record.admin_id)
                || state.retired_admins.contains(&record.admin_id)
            {
                return Err(RosterError::Refused("admin ID is in use or retired"));
            }
            if state.admins.len() >= limits::MAX_ADMINS {
                return Err(RosterError::OverLimit("admins"));
            }
            if state.admins.len() + state.retired_admins.len() >= limits::MAX_RETIRED_IDS
                || !state.signing_key_room()
            {
                return Err(RosterError::OverLimit("retired admin IDs or keys"));
            }
            record.key.parse()?;
            if state.key_in_use(&record.key) {
                return Err(RosterError::Refused("admin key is in use or retired"));
            }
            Ok(())
        }
        Operation::RemoveAdmin(id) => {
            if !state.admins.contains_key(id) {
                return Err(RosterError::Refused("admin is not in the roster"));
            }
            check_admins_remain(state, 1)
        }
        Operation::RemoveAccount(account) => {
            let removed = state
                .admins
                .values()
                .filter(|a| a.account_id == *account)
                .count();
            if removed == 0 {
                return Err(RosterError::Refused("account has no admin keys"));
            }
            check_admins_remain(state, removed)
        }
        Operation::SetDelegation(delegation) => check_delegation(state, delegation),
        Operation::WithdrawDelegation(id) => match state.delegations.get(id) {
            None => Err(RosterError::Refused("delegation is not in the roster")),
            Some(d) if d.role == Role::Keeper => Err(RosterError::Refused(
                "the keeper is replaced, never withdrawn",
            )),
            Some(_) => Ok(()),
        },
        Operation::IssueSetupPolicy(policy) => {
            if Some(&policy.issuer) != admin {
                return Err(RosterError::Refused("setup policy issuer must sign it"));
            }
            if state.policies.contains_key(&policy.policy_id)
                || state.retired_policies.contains(&policy.policy_id)
            {
                return Err(RosterError::Refused("setup policy ID is in use or retired"));
            }
            if state.policies.len() >= limits::MAX_SETUP_POLICIES {
                return Err(RosterError::OverLimit("setup policies"));
            }
            if state.policies.len() + state.retired_policies.len() >= limits::MAX_RETIRED_IDS {
                return Err(RosterError::OverLimit("retired setup policy IDs"));
            }
            crate::record::check_tags(&policy.tags)?;
            if !policy.valid_window() {
                return Err(RosterError::Refused("invalid setup policy window"));
            }
            if policy
                .offline_seconds
                .is_some_and(|window| !limits::setup_offline_window(window.get()))
            {
                return Err(RosterError::Refused("invalid setup offline window"));
            }
            Ok(())
        }
        Operation::RevokeSetupPolicy(id) => {
            if !state.policies.contains_key(id) {
                return Err(RosterError::Refused("setup policy is not active"));
            }
            Ok(())
        }
        Operation::ClaimSetupUse(claim) => check_claim(state, claim),
        Operation::RemoveOfflineSetupMachine(removal) => check_offline_removal(state, removal),
    }
}

/// Check that the machine is live. Admissions already reserve room for retirement.
fn check_machine_retirement(state: &RosterState, id: &InstallationId) -> Result<(), RosterError> {
    if !state.machines.contains_key(id) {
        return Err(RosterError::Refused("machine is not in the roster"));
    }
    Ok(())
}

/// Verify the permission and time bounds in the keeper's signed removal record.
fn check_offline_removal(
    state: &RosterState,
    removal: &OfflineSetupRemoval,
) -> Result<(), RosterError> {
    check_machine_retirement(state, &removal.installation_id)?;
    let admission = state
        .offline_admissions
        .get(&removal.installation_id)
        .filter(|admission| admission.policy_id == removal.policy_id)
        .ok_or(RosterError::Refused(
            "machine has no offline removal permission under this policy",
        ))?;
    if removal.offline_since < admission.admitted_at
        || removal.removed_at < state.last_accepted_at
        || removal
            .offline_since
            .checked_add(u64::from(admission.offline_seconds.get()))
            .is_none_or(|deadline| deadline > removal.removed_at)
    {
        return Err(RosterError::Refused("setup offline window has not elapsed"));
    }
    Ok(())
}

/// Refuse removing the last administrator keys in a normal change. Room
/// in the retired lists is never a reason: adds keep room for removals.
fn check_admins_remain(state: &RosterState, removing: usize) -> Result<(), RosterError> {
    if state.admins.len() <= removing {
        return Err(RosterError::Refused("cannot remove the last administrator"));
    }
    Ok(())
}

/// Check a machine about to be admitted, by an admin or a setup claim.
fn check_new_machine(state: &RosterState, record: &MachineRecord) -> Result<(), RosterError> {
    record.check_fields()?;
    record.identity_key.parse()?;
    let id = &record.installation_id;
    if state.machines.contains_key(id) {
        return Err(RosterError::Refused(
            "installation is already in the roster",
        ));
    }
    if state.retired_machines.contains_key(id) {
        return Err(RosterError::Refused(
            "installation ID was removed and cannot rejoin",
        ));
    }
    if state.key_in_use(&record.identity_key) {
        return Err(RosterError::Refused("identity key is in use or retired"));
    }
    if let Some(wg) = &record.wireguard_key
        && (state.by_wireguard.contains_key(wg) || state.retired_keys.contains(wg))
    {
        return Err(RosterError::Refused("WireGuard key is in use or retired"));
    }
    if state.machines.len() >= limits::MAX_MACHINES {
        return Err(RosterError::OverLimit("machines"));
    }
    // Keep room to retire every live machine later (#763 F8).
    if state.machines.len() + state.retired_machines.len() >= limits::MAX_RETIRED_MACHINES {
        return Err(RosterError::OverLimit(
            "installations ever admitted; re-pair with a fresh genesis",
        ));
    }
    Ok(())
}

/// Check a delegation being set or replaced.
fn check_delegation(
    state: &RosterState,
    delegation: &crate::record::Delegation,
) -> Result<(), RosterError> {
    delegation.key.parse()?;
    if state
        .retired_delegations
        .contains(&delegation.delegation_id)
    {
        return Err(RosterError::Refused(
            "delegation ID was withdrawn or replaced and cannot return",
        ));
    }
    // Every set brings a key no live or retired key shares a half with; a
    // replacement retires the old key (#763 F5).
    if state.key_in_use(&delegation.key) {
        return Err(RosterError::Refused("delegation key is in use or retired"));
    }
    if !state.signing_key_room() {
        return Err(RosterError::OverLimit("retired delegation keys"));
    }
    if let Some(existing) = state.delegations.get(&delegation.delegation_id) {
        if existing.role != delegation.role {
            return Err(RosterError::Refused("a delegation keeps its role"));
        }
        if delegation.epoch <= existing.epoch {
            return Err(RosterError::Refused(
                "a replaced delegation needs a higher epoch",
            ));
        }
        return Ok(());
    }
    // A new ID either adds a delegation or retires the old keeper's ID.
    if state.delegations.len() + state.retired_delegations.len() >= limits::MAX_RETIRED_IDS {
        return Err(RosterError::OverLimit("retired delegation IDs"));
    }
    if delegation.role == Role::Keeper {
        // A new keeper delegation replaces the current keeper.
        if delegation.epoch <= state.keeper().epoch {
            return Err(RosterError::Refused("a new keeper needs a higher epoch"));
        }
        return Ok(());
    }
    if state.delegations.len() >= limits::MAX_DELEGATIONS {
        return Err(RosterError::OverLimit("delegations"));
    }
    Ok(())
}

/// Check one setup use as every peer replays it: scope, window at the
/// keeper's acceptance time, exact increment and the machine rules.
fn check_claim(state: &RosterState, claim: &SetupClaimOp) -> Result<(), RosterError> {
    let entry = state
        .policies
        .get(&claim.policy_id)
        .ok_or(RosterError::Refused("setup policy is not active"))?;
    let policy = &entry.policy;
    if claim.accepted_at < policy.not_before || claim.accepted_at >= entry.deadline() {
        return Err(RosterError::Refused(
            "setup claim outside the policy window",
        ));
    }
    if claim.accepted_at < state.last_accepted_at {
        return Err(RosterError::Refused("setup claim time goes back"));
    }
    if Some(claim.use_number) != entry.uses.checked_add(1) {
        return Err(RosterError::Refused("setup use number is not the next one"));
    }
    if policy.max_uses != 0 && claim.use_number > policy.max_uses {
        return Err(RosterError::SetupUsesExhausted);
    }
    let record = &claim.record;
    if policy.allowed_kinds & record.kind.mask_bit() == 0 {
        return Err(RosterError::Refused(
            "setup policy does not allow this machine kind",
        ));
    }
    if policy.allowed_modes & record.mode.mask_bit() == 0 {
        return Err(RosterError::Refused(
            "setup policy does not allow this install mode",
        ));
    }
    if record.tags != policy.tags {
        return Err(RosterError::Refused(
            "machine tags differ from the setup policy",
        ));
    }
    check_new_machine(state, record)
}

/// Apply a change that [`check_change`] and [`check_order`] accepted.
pub(crate) fn commit_change(state: &mut RosterState, delta: &Delta, digest: Digest) {
    match &delta.op {
        Operation::AddMachine(record) => state.insert_machine(record.clone()),
        Operation::RemoveMachine(id) => retire_machine(state, id),
        Operation::AddAdmin(record) => {
            state.admins.insert(record.admin_id, record.clone());
        }
        Operation::RemoveAdmin(id) => retire_admin(state, *id),
        Operation::RemoveAccount(account) => {
            let ids: Vec<_> = state
                .admins
                .values()
                .filter(|a| a.account_id == *account)
                .map(|a| a.admin_id)
                .collect();
            for id in ids {
                retire_admin(state, id);
            }
        }
        Operation::SetDelegation(delegation) => {
            if delegation.role == Role::Keeper
                && !state.delegations.contains_key(&delegation.delegation_id)
            {
                let old = state.keeper().delegation_id;
                retire_delegation(state, &old);
            }
            if let Some(replaced) = state
                .delegations
                .insert(delegation.delegation_id, delegation.clone())
            {
                state.retire_signing_key(&replaced.key);
            }
        }
        Operation::WithdrawDelegation(id) => retire_delegation(state, id),
        Operation::IssueSetupPolicy(policy) => {
            state.policies.insert(
                policy.policy_id,
                PolicyState {
                    policy: policy.clone(),
                    uses: 0,
                    last_use_at: 0,
                },
            );
        }
        Operation::RevokeSetupPolicy(id) => {
            state.policies.remove(id);
            state.retired_policies.insert(*id);
        }
        Operation::ClaimSetupUse(claim) => {
            if let Some(entry) = state.policies.get_mut(&claim.policy_id) {
                entry.uses = claim.use_number;
                entry.last_use_at = claim.accepted_at;
                if let Some(offline_seconds) = entry.policy.offline_seconds {
                    state.offline_admissions.insert(
                        claim.record.installation_id,
                        OfflineAdmission {
                            policy_id: claim.policy_id,
                            admitted_at: claim.accepted_at,
                            offline_seconds,
                        },
                    );
                }
            }
            state.last_accepted_at = claim.accepted_at;
            state.insert_machine(claim.record.clone());
        }
        Operation::RemoveOfflineSetupMachine(removal) => {
            retire_machine(state, &removal.installation_id);
            state.last_accepted_at = removal.removed_at;
        }
    }
    state.generation = delta.header.generation;
    state.head = digest;
}

/// Move a machine to the retired set with its keys.
fn retire_machine(state: &mut RosterState, id: &InstallationId) {
    if let Some(record) = state.machines.remove(id) {
        state.offline_admissions.remove(id);
        let half = record.identity_key.ed25519_half();
        let rho = record.identity_key.mldsa_rho();
        state.by_identity.remove(&half);
        state.by_mldsa.remove(&rho);
        state.retired_keys.insert(half);
        state.retired_keys.insert(rho);
        let mut wg_bytes = [0; 32];
        if let Some(wg) = record.wireguard_key {
            state.by_wireguard.remove(&wg);
            state.retired_keys.insert(wg);
            wg_bytes = wg;
        }
        state.retired_machines.insert(
            *id,
            Retirement {
                installation_id: *id,
                identity_ed25519: half,
                identity_mldsa: rho,
                wireguard_key: wg_bytes,
            },
        );
    }
}

/// Remove a delegation and retire its ID and key, so neither returns and
/// subkeys it signed never verify again.
fn retire_delegation(state: &mut RosterState, id: &crate::ids::DelegationId) {
    if let Some(old) = state.delegations.remove(id) {
        state.retire_signing_key(&old.key);
        state.retired_delegations.insert(*id);
    }
}

/// Remove an admin key, retire its ID and both key halves, and cancel the
/// policies it issued (design: "Removing an issuing signer cancels its
/// unspent policies").
fn retire_admin(state: &mut RosterState, id: crate::ids::AdminId) {
    if let Some(old) = state.admins.remove(&id) {
        state.retire_signing_key(&old.key);
    }
    state.retired_admins.insert(id);
    let cancelled: Vec<_> = state
        .policies
        .values()
        .filter(|p| p.policy.issuer == id)
        .map(|p| p.policy.policy_id)
        .collect();
    for policy in cancelled {
        state.policies.remove(&policy);
        state.retired_policies.insert(policy);
    }
}

/// Retirement rules checked directly on a state (#763 F8, F9).
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::admin::LocalAdminKey;
    use crate::build::RoleKey;
    use crate::ids::{AccountId, DeploymentId, InstallationId};
    use crate::record::{CompositeKey, InstallMode, MachineKind};

    /// A state with one admin, one keeper and one live machine.
    fn state_with_machine() -> (RosterState, MachineRecord) {
        let mut state = RosterState::empty(DeploymentId::random().unwrap());
        let admin = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
        state.admins.insert(admin.record().admin_id, admin.record());
        let keeper = RoleKey::generate().unwrap().delegation(Role::Keeper, 1);
        state.delegations.insert(keeper.delegation_id, keeper);
        let record = machine(fresh_key());
        state.insert_machine(record.clone());
        state.check_invariants().unwrap();
        (state, record)
    }

    /// A new, valid composite public key.
    fn fresh_key() -> CompositeKey {
        CompositeKey::from_public(infraternal_sig::SecretKey::generate().unwrap().public_key())
    }

    /// A host record with a fresh ID and no `WireGuard` key.
    fn machine(identity_key: CompositeKey) -> MachineRecord {
        MachineRecord {
            installation_id: InstallationId::random().unwrap(),
            identity_key,
            wireguard_key: None,
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        }
    }

    /// `old`'s ML-DSA half joined to a new Ed25519 half: a different
    /// composite key that reuses one half.
    fn reuse_mldsa_half(old: &CompositeKey) -> CompositeKey {
        let mut key = fresh_key();
        let split = crate::record::COMPOSITE_KEY_BYTES - 32;
        key.0[..split].copy_from_slice(&old.0[..split]);
        key.parse().unwrap();
        key
    }

    /// F9: a key that reuses the ML-DSA half of a live or removed machine
    /// key is refused.
    #[test]
    fn mldsa_half_of_a_live_or_removed_key_is_refused() {
        let (mut state, record) = state_with_machine();
        let reused = machine(reuse_mldsa_half(&record.identity_key));
        assert!(check_new_machine(&state, &reused).is_err());
        retire_machine(&mut state, &record.installation_id);
        state.check_invariants().unwrap();
        assert!(check_new_machine(&state, &reused).is_err());
        assert!(check_new_machine(&state, &machine(fresh_key())).is_ok());
    }

    /// F8: when live plus retired machines reach the limit, a removal is
    /// still accepted and an add is refused instead.
    #[test]
    fn full_retired_list_refuses_adds_never_removals() {
        let (mut state, record) = state_with_machine();
        for n in 0..limits::MAX_RETIRED_MACHINES - 1 {
            let mut id = [0xff; 16];
            id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
            let id = InstallationId(id);
            state.retired_machines.insert(
                id,
                Retirement {
                    installation_id: id,
                    identity_ed25519: [0; 32],
                    identity_mldsa: [0; 32],
                    wireguard_key: [0; 32],
                },
            );
        }
        state.check_invariants().unwrap();
        let remove = Operation::RemoveMachine(record.installation_id);
        assert!(check_operation(&state, &remove, None).is_ok());
        let add = Operation::AddMachine(machine(fresh_key()));
        assert!(matches!(
            check_operation(&state, &add, None),
            Err(RosterError::OverLimit(_))
        ));
        retire_machine(&mut state, &record.installation_id);
        state.check_invariants().unwrap();
    }
}
