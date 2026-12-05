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
use crate::ids::Digest;
use crate::limits;
use crate::object::{
    Delta, Operation, SetupClaimOp, contexts, possession_context, possession_statement, verify_with,
};
use crate::record::{MachineRecord, Retirement, Role};
use crate::state::{PolicyState, RosterState};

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
        Operation::RemoveMachine(id) => {
            if !state.machines.contains_key(id) {
                return Err(RosterError::Refused("machine is not in the roster"));
            }
            if state.retired_machines.len() >= limits::MAX_RETIRED_MACHINES {
                return Err(RosterError::OverLimit("retired machines"));
            }
            Ok(())
        }
        Operation::AddAdmin(record) => {
            if state.admins.contains_key(&record.admin_id)
                || state.retired_admins.contains(&record.admin_id)
            {
                return Err(RosterError::Refused("admin ID is in use or retired"));
            }
            if state.admins.len() >= limits::MAX_ADMINS {
                return Err(RosterError::OverLimit("admins"));
            }
            record.key.parse()?;
            if state.key_in_use(&record.key.ed25519_half()) {
                return Err(RosterError::Refused("admin key is already in use"));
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
            crate::record::check_tags(&policy.tags)?;
            if policy.not_after <= policy.not_before {
                return Err(RosterError::Refused("setup policy window is empty"));
            }
            check_retired_ids(state)
        }
        Operation::RevokeSetupPolicy(id) => {
            if !state.policies.contains_key(id) {
                return Err(RosterError::Refused("setup policy is not active"));
            }
            check_retired_ids(state)
        }
        Operation::ClaimSetupUse(claim) => check_claim(state, claim),
    }
}

/// Refuse removing the last administrator keys in a normal change.
fn check_admins_remain(state: &RosterState, removing: usize) -> Result<(), RosterError> {
    if state.admins.len() <= removing {
        return Err(RosterError::Refused("cannot remove the last administrator"));
    }
    check_retired_ids(state)
}

/// Refuse a change that would overflow the retired-ID lists.
fn check_retired_ids(state: &RosterState) -> Result<(), RosterError> {
    if state.retired_admins.len() + limits::MAX_ADMINS > limits::MAX_RETIRED_IDS
        || state.retired_policies.len() + limits::MAX_SETUP_POLICIES > limits::MAX_RETIRED_IDS
    {
        return Err(RosterError::OverLimit("retired IDs"));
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
    if state.key_in_use(&record.identity_key.ed25519_half()) {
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
    Ok(())
}

/// Check a delegation being set or replaced.
fn check_delegation(
    state: &RosterState,
    delegation: &crate::record::Delegation,
) -> Result<(), RosterError> {
    delegation.key.parse()?;
    let half = delegation.key.ed25519_half();
    if let Some(existing) = state.delegations.get(&delegation.delegation_id) {
        if existing.role != delegation.role {
            return Err(RosterError::Refused("a delegation keeps its role"));
        }
        if delegation.epoch <= existing.epoch {
            return Err(RosterError::Refused(
                "a replaced delegation needs a higher epoch",
            ));
        }
        if existing.key.ed25519_half() != half && state.key_in_use(&half) {
            return Err(RosterError::Refused("delegation key is already in use"));
        }
        if existing.key == delegation.key {
            return Err(RosterError::Refused(
                "a replaced delegation needs a new key",
            ));
        }
        return Ok(());
    }
    if state.key_in_use(&half) {
        return Err(RosterError::Refused("delegation key is already in use"));
    }
    if delegation.role == Role::Keeper {
        // A new keeper delegation replaces the current keeper in place.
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
    if claim.accepted_at < policy.not_before || claim.accepted_at >= policy.not_after {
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
        return Err(RosterError::Refused("setup policy has no uses left"));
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
                state.delegations.remove(&old);
            }
            state
                .delegations
                .insert(delegation.delegation_id, delegation.clone());
        }
        Operation::WithdrawDelegation(id) => {
            state.delegations.remove(id);
        }
        Operation::IssueSetupPolicy(policy) => {
            state.policies.insert(
                policy.policy_id,
                PolicyState {
                    policy: policy.clone(),
                    uses: 0,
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
            }
            state.last_accepted_at = claim.accepted_at;
            state.insert_machine(claim.record.clone());
        }
    }
    state.generation = delta.header.generation;
    state.head = digest;
}

/// Move a machine to the retired set with its keys.
fn retire_machine(state: &mut RosterState, id: &crate::ids::InstallationId) {
    if let Some(record) = state.machines.remove(id) {
        let half = record.identity_key.ed25519_half();
        state.by_identity.remove(&half);
        state.retired_keys.insert(half);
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
                wireguard_key: wg_bytes,
            },
        );
    }
}

/// Remove an admin key, retire its ID and cancel the policies it issued
/// (design: "Removing an issuing signer cancels its unspent policies").
fn retire_admin(state: &mut RosterState, id: crate::ids::AdminId) {
    state.admins.remove(&id);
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
