//! The rules for one roster change: who may sign it and what it may do.
//!
//! An admin may approve every operation that needs an approver, except a
//! host's own key rotation. A person's key may approve only adding,
//! removing or replacing the key of a host its own account owns, or setting
//! that host's plain tags ([`check_person_scope`], R1-N (b), owner Q2). A
//! host's identity key approves exactly one thing: rotating its own keys
//! ([`Operation::RotateHostKey`], U5 #801). Only a record of kind
//! [`MachineKind::Host`] counts: a device's key approves no roster change at
//! all, not even its own rotation ([`check_host_scope`], JD4 review P2-3).
//!
//! Role tags (U5, contract `contracts/u5-roles.md` §3): a tag change that
//! adds, drops or swaps a role tag ([`HostRole`]) needs an admin, and one
//! that gives a host a role it did not hold must name the capability report
//! the admin looked at. Plain tags grant nothing and are free.
//!
//! Applying a change is two steps. [`check_change`] verifies the header,
//! the approver's signature, any possession proof and every operation rule
//! against the parent state, without touching it. [`commit_change`] then
//! mutates the state and cannot fail, so a refused change never leaves a
//! half-applied state behind. The keeper countersignature is checked
//! separately ([`check_order`]) because the keeper itself runs
//! [`check_change`] on a proposal before it countersigns.

use std::sync::Arc;

use crate::error::RosterError;
use crate::ids::{Digest, InstallationId};
use crate::limits;
use crate::object::{
    Approver, Delta, MachineKeyReplacement, OfflineSetupRemoval, Operation, SetupClaimOp, contexts,
    possession_context, possession_statement, verify_with,
};
use crate::record::{CompositeKey, MachineKind, MachineRecord, Retirement, Role};
use crate::roles::{HostRole, SetHostTags};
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
    check_unsigned(state, delta)?;
    check_approver_sig(state, delta, digest)
}

/// Verify a join-link proposal (contract `join-link.md` §7): every rule of
/// [`check_change`] except the possession proof and the keeper
/// countersignature, which do not exist yet when the host checks it.
///
/// Callers must have refused a possession proof or keeper signature on the
/// proposal already (`Proposal::from_bytes` does): this function does not
/// look at either, so it must never be the only check on a change.
///
/// # Errors
///
/// The first rule that refuses the proposal.
pub(crate) fn check_proposal_rules(
    state: &RosterState,
    delta: &Delta,
    digest: &Digest,
) -> Result<(), RosterError> {
    check_proposal_unsigned(state, delta)?;
    check_approver_sig(state, delta, digest)
}

/// The rules of a join-link proposal that need no signature at all: the
/// header, who approves and what they may approve, and the operation rules.
/// The join-link builders run this before they ask anyone to sign.
///
/// # Errors
///
/// The first rule that refuses the proposal.
pub(crate) fn check_proposal_unsigned(
    state: &RosterState,
    delta: &Delta,
) -> Result<(), RosterError> {
    let admin = check_header_and_approver(state, delta)?;
    check_operation(state, &delta.op, admin)
}

/// Verify the approver's signature over the generation ID, under the
/// approver's own context. A change with no approver passes only when the
/// operation needs none, which [`check_header_and_approver`] checked.
fn check_approver_sig(
    state: &RosterState,
    delta: &Delta,
    digest: &Digest,
) -> Result<(), RosterError> {
    match (&delta.approver, &delta.approver_sig) {
        (Some(approver), Some(sig)) => {
            // check_header_and_approver already found the approver's key.
            let (key, what) = match approver {
                Approver::Admin(id) => (state.admin(id).map(|a| &a.key), "admin"),
                Approver::Person(account) => (state.person(account).map(|p| &p.key), "person"),
                // The key the host holds in the parent state: for a
                // rotation that is the old key, never the new one.
                // check_host_scope already refused a record that is not a
                // host, so a device's key never gets this far.
                Approver::Host(id) => (state.machine(id).map(|m| &m.identity_key), "host"),
            };
            let key = key.ok_or(RosterError::Signature("change signed by an unknown key"))?;
            verify_with(key, approver.context(), &digest.0, sig, what)
        }
        (None, None) => Ok(()),
        _ => Err(RosterError::Signature(
            "an approver and its signature come together",
        )),
    }
}

/// Every rule of `delta` except the approver's and the keeper's
/// signatures: the header, who approves and what they may approve, the
/// possession proof and the operation rules. The builders run this before
/// they ask anyone to sign, so a refused change is never put in front of a
/// person or an admin at all.
///
/// # Errors
///
/// The first rule that refuses the change.
pub(crate) fn check_unsigned(state: &RosterState, delta: &Delta) -> Result<(), RosterError> {
    let admin = check_header_and_approver(state, delta)?;
    if let (Some(statement), Some(context)) = (
        possession_statement(&state.deployment, &delta.op),
        possession_context(&delta.op),
    ) {
        let key = subject_key(&delta.op);
        let sig = delta
            .subject_sig
            .as_ref()
            .ok_or(RosterError::Signature("missing possession proof"))?;
        verify_with(key, context, &statement.0, sig, "possession")?;
    }
    check_operation(state, &delta.op, admin)
}

/// The header rules (deployment, generation, parent, current keeper) and
/// the approver rules (an approver exactly when the operation needs one, a
/// known key, and a person only within their own hosts). Returns the admin
/// who approves, when it is an admin, for the setup policy issuer rule.
fn check_header_and_approver<'d>(
    state: &RosterState,
    delta: &'d Delta,
) -> Result<Option<&'d crate::ids::AdminId>, RosterError> {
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
    // Fail closed: an approver exactly when the operation needs one, and
    // only the host itself for a key rotation.
    match (&delta.approver, delta.op.needs_approver()) {
        (Some(Approver::Admin(_) | Approver::Person(_)), true) if delta.op.host_signs() => Err(
            RosterError::Refused("only the host itself approves its key rotation"),
        ),
        (Some(Approver::Host(id)), true) => {
            check_host_scope(state, &delta.op, id)?;
            Ok(None)
        }
        (Some(Approver::Admin(id)), true) => {
            let admin = state
                .admin(id)
                .ok_or(RosterError::Signature("change signed by an unknown admin"))?;
            check_admin_scope(state, &delta.op, &admin.account_id)?;
            Ok(Some(id))
        }
        (Some(Approver::Person(account)), true) => {
            state
                .person(account)
                .ok_or(RosterError::Signature("change signed by an unknown person"))?;
            check_person_scope(state, &delta.op, account)?;
            Ok(None)
        }
        (None, false) => Ok(None),
        _ => Err(RosterError::Signature(
            "the approver does not match the operation",
        )),
    }
}

/// Check that an admin acts on no one else's own device (D520, owner,
/// 2026-12-12 23:31 IST: "the person approves every change that touches their
/// own devices"; #951 slice A6a).
///
/// A device belongs to a person when its owner account holds a live person
/// key. For such a device an admin may neither add it nor replace its keys,
/// unless the account is the admin's own. Either would let the admin's key
/// stand in for the person's device (trust-compare §1.3 (b)): an added device
/// signs as the person, and a replaced key locks the real device out while
/// the admin's key is trusted in its place.
///
/// Everything else stays as it was:
/// - Removal stays open to admins, because it only takes access away. When
///   another admin removes a whole account, its kept devices (D-M3) move to
///   the removing admin's account (`give_kept_devices`, D531).
/// - Tag and role changes stay admin-signed, a person's own devices included
///   (D524: the admin assigns roles on every device; the person does not
///   co-sign).
/// - An account with no live person key (for example the deployment's own
///   machines) is not a person's, so admins still add and re-key there.
///   Company devices proper come with #951 OQ2.
///
/// An admin also never takes over another account (#976, #951 A4′):
/// - **No person key for an account that owns devices.** Otherwise an admin
///   could give a person key it holds to an account whose devices it did not
///   enrol and act as that account. A removal already moves the removed
///   person's devices to the removing admin (D531), so a re-added person
///   starts with none. Every account's first person key comes before its
///   devices, and the admin's own account is exempt (the deployment's own
///   hosts belong to the owner).
/// - **No admin key on another account that is a person's or owns devices.**
///   An admin key on that account would pass the own-account exemption above.
/// - **No key on another admin's account.** An admin's own account gets new
///   person and admin keys from that admin only. Otherwise an admin could
///   plant a key on a device-free admin account and act as it once that
///   account enrols or keeps a device (Astra review of #951 A4″, P1).
///
/// Devices never lose their owner's keys (Astra review of #951 A4″, P1):
/// - **Ownership moves only with the whole account.** Removing one key of an
///   account (`RemovePerson`, `RemoveAdmin`) moves nothing, so an admin
///   cannot take the devices of an account whose other key is still live.
/// - **No removal leaves devices behind with no key.** A `RemovePerson` or
///   `RemoveAdmin` that takes the last key of an account owning live devices
///   is refused; the admin removes the whole account instead, which hands
///   the devices to that admin (D531). An admin's own `RemoveAccount` is
///   refused while the account owns devices, because there is no one else to
///   hand them to. Otherwise the devices would sit under an account with no
///   key, where any admin could re-key them.
///
/// The same holds between admins: a device whose owner account holds a live
/// admin key is added or re-keyed only by an admin of that account. Without
/// this, any admin could swap the key of a device another admin owns, a
/// removed person's kept devices included (D531). Optional rule, a question
/// for kayg under D524: it also stops admins re-keying each other's devices,
/// the owner's genesis hosts included.
///
/// These rules only refuse, so the roster format and the genesis bytes stay
/// as they are. Telling a re-added person apart from the one removed
/// (incarnation) comes with access grants (#951 A6), which change the format
/// anyway, and a person replacing their own key comes in a later slice.
///
/// # Errors
///
/// [`RosterError::Refused`] for an admin-approved add or key replacement of a
/// device whose owner is another account with a live person or admin key; an
/// admin-approved person or admin key for another account that holds a
/// person key, an admin key or owns a live device; and a removal that would
/// leave live devices under an account with no key.
fn check_admin_scope(
    state: &RosterState,
    op: &Operation,
    admin_account: &crate::ids::AccountId,
) -> Result<(), RosterError> {
    let owner = match op {
        Operation::AddPerson(record) => {
            if record.account_id != *admin_account && owns_live_device(state, &record.account_id) {
                return Err(RosterError::Refused(
                    "an admin never gives a person key to an account that owns devices; remove its devices first",
                ));
            }
            if record.account_id != *admin_account && has_admin_key(state, &record.account_id) {
                return Err(RosterError::Refused(
                    "an admin never adds a key to another admin's account; that admin adds it",
                ));
            }
            return Ok(());
        }
        Operation::AddAdmin(record) => {
            if record.account_id != *admin_account
                && (state.person(&record.account_id).is_some()
                    || owns_live_device(state, &record.account_id))
            {
                return Err(RosterError::Refused(
                    "an admin never adds an admin key to another person's account",
                ));
            }
            if record.account_id != *admin_account && has_admin_key(state, &record.account_id) {
                return Err(RosterError::Refused(
                    "an admin never adds a key to another admin's account; that admin adds it",
                ));
            }
            return Ok(());
        }
        Operation::RemoveAdmin(id) => {
            let Some(account) = state.admin(id).map(|admin| admin.account_id) else {
                // `check_operation` refuses an admin that is not live.
                return Ok(());
            };
            let keeps_admin = state
                .admins()
                .any(|admin| admin.account_id == account && admin.admin_id != *id);
            if !keeps_admin && state.person(&account).is_none() && owns_live_device(state, &account)
            {
                return Err(RosterError::Refused(
                    "removing this key leaves its account's devices with no owner; remove the whole account instead",
                ));
            }
            return Ok(());
        }
        Operation::RemovePerson(account) => {
            if !has_admin_key(state, account) && owns_live_device(state, account) {
                return Err(RosterError::Refused(
                    "removing this key leaves its account's devices with no owner; remove the whole account instead",
                ));
            }
            return Ok(());
        }
        Operation::RemoveAccount(account) => {
            if account == admin_account && owns_live_device(state, account) {
                return Err(RosterError::Refused(
                    "an admin never removes their own account while it owns devices; remove or hand over the devices first",
                ));
            }
            return Ok(());
        }
        Operation::AddMachine(record) => record.owner,
        Operation::ReplaceMachineKey(MachineKeyReplacement {
            installation_id, ..
        }) => match state.machine(installation_id) {
            Some(record) => record.owner,
            // `check_key_replacement` refuses a host that is not live.
            None => return Ok(()),
        },
        _ => return Ok(()),
    };
    if owner != *admin_account && state.person(&owner).is_some() {
        return Err(RosterError::Refused(
            "an admin never adds or re-keys a person's own device; the person approves it",
        ));
    }
    if owner != *admin_account && state.admins().any(|admin| admin.account_id == owner) {
        return Err(RosterError::Refused(
            "an admin never adds or re-keys another admin's device; that admin approves it",
        ));
    }
    Ok(())
}

/// Whether `account` owns a live device. A linear scan: person and admin
/// additions and removals are rare, and an owner index would grow every
/// state copy and the browser verifier's WebAssembly.
fn owns_live_device(state: &RosterState, account: &crate::ids::AccountId) -> bool {
    state.machines().any(|machine| machine.owner == *account)
}

/// Whether `account` holds a live admin key.
fn has_admin_key(state: &RosterState, account: &crate::ids::AccountId) -> bool {
    state.admins().any(|admin| admin.account_id == *account)
}

/// Check that a host approves only the rotation of its own keys, that it
/// is still live (a removed host has no key to sign with), and that the
/// record really is a host.
///
/// The kind check matters because [`Approver::Host`] names a record by its
/// installation ID, and a person's device has a record in the same table.
/// Without it a live device could sign `RotateHostKey` of itself with its
/// device key, changing the roster with no admin and no person involved,
/// while the contracts promise that a device's key is never an approver
/// (JD4 review P2-3, #801). Every path that accepts a host approval (the
/// builder, the keeper, a verifier, the join-link checks) runs through
/// [`check_header_and_approver`], so this one refusal covers them all.
///
/// A rotation replaces a `WireGuard` key; it never grants the first one
/// (#951). A host admitted without a mesh key (a setup claim, whose proof
/// peers cannot check) would otherwise sign its own way into the mesh with
/// no admin or person at any step. Its first key comes only from an
/// enrollment peers can verify: today an admin's or its person's
/// `ReplaceMachineKey`. A rotation that keeps no mesh key is still allowed.
fn check_host_scope(
    state: &RosterState,
    op: &Operation,
    host: &InstallationId,
) -> Result<(), RosterError> {
    let Operation::RotateHostKey(rotation) = op else {
        return Err(RosterError::Refused(
            "a host's key approves only its own key rotation",
        ));
    };
    if rotation.installation_id != *host {
        return Err(RosterError::Refused(
            "a host's key approves only its own key rotation",
        ));
    }
    let Some(record) = state.machine(host) else {
        return Err(RosterError::Signature("change signed by an unknown host"));
    };
    if record.kind != MachineKind::Host {
        return Err(RosterError::Refused(
            "only a host's own key approves its key rotation; a device's key approves nothing",
        ));
    }
    if record.wireguard_key.is_none() && rotation.wireguard_key.is_some() {
        return Err(RosterError::Refused(
            "a host's own rotation never gives it a first WireGuard key; an admin or its person enrols it",
        ));
    }
    Ok(())
}

/// The role tags in `tags`, in tag order. Plain tags are skipped.
fn role_tags(tags: &[crate::ids::TagId]) -> impl Iterator<Item = &crate::ids::TagId> {
    tags.iter().filter(|tag| HostRole::from_tag(tag).is_some())
}

/// Check that a person approves only a change to a host their own account
/// owns (R1-N (b)): adding a host owned by them, removing or replacing the
/// key of one of theirs, or setting its plain tags, within their change
/// allowance. Every other operation needs an admin.
///
/// A host a person adds carries no tags and no mesh addresses. Tags are
/// access rules, which only an admin device signs (D491 Q4); mesh
/// addresses are assigned, never chosen by the host (a setup claim may not
/// carry them either). A person may later set plain tags on their own host,
/// but its role tags must come out exactly as they were: only admins assign
/// roles (owner Q2, 2026-12-10).
fn check_person_scope(
    state: &RosterState,
    op: &Operation,
    account: &crate::ids::AccountId,
) -> Result<(), RosterError> {
    let owner = match op {
        Operation::AddMachine(record) => {
            if !record.tags.is_empty() {
                return Err(RosterError::Refused("only an admin assigns tags"));
            }
            if record.mesh_v4.is_some() || record.mesh_v6.is_some() {
                return Err(RosterError::Refused("only an admin assigns mesh addresses"));
            }
            record.owner
        }
        Operation::SetHostTags(set) => {
            let host = state
                .machine(&set.installation_id)
                .ok_or(RosterError::Refused("host is not in the roster"))?;
            // Both lists are strictly ascending, so the role tags compare in
            // order without sorting.
            if !role_tags(&set.tags).eq(role_tags(&host.tags)) {
                return Err(RosterError::Refused("only an admin assigns role tags"));
            }
            host.owner
        }
        Operation::RemoveMachine(id)
        | Operation::ReplaceMachineKey(MachineKeyReplacement {
            installation_id: id,
            ..
        }) => {
            state
                .machine(id)
                .ok_or(RosterError::Refused("host is not in the roster"))?
                .owner
        }
        _ => {
            return Err(RosterError::Refused(
                "a person's key approves only changes to their own hosts",
            ));
        }
    };
    if owner != *account {
        return Err(RosterError::Refused(
            "a person's key approves only changes to their own hosts",
        ));
    }
    if state
        .person_changes(account)
        .is_some_and(|n| n >= limits::MAX_PERSON_HOST_CHANGES)
    {
        return Err(RosterError::OverLimit(
            "host changes by this person; an admin can renew their key",
        ));
    }
    Ok(())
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
        Operation::RotateHostKey(rotation) => &rotation.identity_key,
        Operation::AddMachine(record) => &record.identity_key,
        Operation::ClaimSetupUse(claim) => &claim.record.identity_key,
        Operation::AddAdmin(record) => &record.key,
        Operation::AddPerson(crate::record::PersonRecord { key, .. })
        | Operation::ReplaceMachineKey(MachineKeyReplacement {
            identity_key: key, ..
        }) => key,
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
            if removed == 0 && state.person(account).is_none() {
                return Err(RosterError::Refused("account has no admin or person keys"));
            }
            if removed == 0 {
                return Ok(());
            }
            check_admins_remain(state, removed)
        }
        Operation::AddPerson(record) => {
            if state.person(&record.account_id).is_some() {
                return Err(RosterError::Refused(
                    "account already has a person key; remove it first",
                ));
            }
            if state.people.len() >= limits::MAX_PEOPLE {
                return Err(RosterError::OverLimit("people"));
            }
            if !state.signing_key_room() {
                return Err(RosterError::OverLimit("retired signing keys"));
            }
            record.key.parse()?;
            if state.key_in_use(&record.key) {
                return Err(RosterError::Refused("person key is in use or retired"));
            }
            Ok(())
        }
        Operation::RemovePerson(account) => {
            if state.person(account).is_none() {
                return Err(RosterError::Refused("person is not in the roster"));
            }
            Ok(())
        }
        Operation::ReplaceMachineKey(replacement) => check_key_replacement(
            state,
            &replacement.installation_id,
            &replacement.identity_key,
            replacement.wireguard_key.as_ref(),
        ),
        Operation::RotateHostKey(rotation) => check_key_replacement(
            state,
            &rotation.installation_id,
            &rotation.identity_key,
            rotation.wireguard_key.as_ref(),
        ),
        Operation::SetHostTags(set) => check_host_tags(state, set),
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
        return Err(RosterError::Refused("host is not in the roster"));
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
            "host has no offline removal permission under this policy",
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
/// Its mesh addresses, when it has any, must not be held by a live device.
pub(crate) fn check_new_machine(
    state: &RosterState,
    record: &MachineRecord,
) -> Result<(), RosterError> {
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
        && (state.by_wireguard.contains_key(wg) || state.retired_wireguard.contains(wg))
    {
        return Err(RosterError::Refused("WireGuard key is in use or retired"));
    }
    if state.mesh_address_in_use(record.mesh_v4.as_ref(), record.mesh_v6.as_ref()) {
        return Err(RosterError::Refused(
            "mesh address is held by another device",
        ));
    }
    if state.machines.len() >= limits::MAX_MACHINES {
        return Err(RosterError::OverLimit("hosts"));
    }
    // Keep room to retire every live machine later (#763 F8).
    if state.host_entries() >= limits::MAX_RETIRED_MACHINES {
        return Err(RosterError::OverLimit(
            "installations ever admitted; re-pair with a fresh genesis",
        ));
    }
    Ok(())
}

/// Check new keys for a live host (kayg F2, 2026-12-09). The host keeps its
/// ID and attributes, so its record with the new keys must pass the same
/// field rules as an add, and the new keys must be fresh: no half of the
/// identity key and no `WireGuard` key already live (the host's own old
/// ones included) or ever retired.
///
/// A recovery ([`Operation::ReplaceMachineKey`]) and a host's own rotation
/// ([`Operation::RotateHostKey`]) share these rules; they differ only in who
/// approves and, at the keeper, in the rotation's clock and rate limits.
pub(crate) fn check_key_replacement(
    state: &RosterState,
    id: &InstallationId,
    identity_key: &CompositeKey,
    wireguard_key: Option<&[u8; 32]>,
) -> Result<(), RosterError> {
    if state.machine(id).is_none() {
        return Err(RosterError::Refused(
            "only a host in the roster can get new keys",
        ));
    }
    // The rest of the record was checked when the host was added; only the
    // new WireGuard key needs the field rule.
    if wireguard_key == Some(&[0; 32]) {
        return Err(RosterError::Refused("all-zero WireGuard key"));
    }
    identity_key.parse()?;
    if state.key_in_use(identity_key) {
        return Err(RosterError::Refused("identity key is in use or retired"));
    }
    if let Some(wg) = wireguard_key
        && (state.by_wireguard.contains_key(wg) || state.retired_wireguard.contains(wg))
    {
        return Err(RosterError::Refused("WireGuard key is in use or retired"));
    }
    // The old keys take one retirement entry; keep room to retire every
    // live host later (#763 F8).
    if state.host_entries() >= limits::MAX_RETIRED_MACHINES {
        return Err(RosterError::OverLimit(
            "host keys ever replaced; re-pair with a fresh genesis",
        ));
    }
    Ok(())
}

/// Check a whole new tag set for a live host (operation 15): the same
/// count and order rules as on a record, and a capability report whenever
/// the set gives the host a role tag it did not hold. Who may approve which
/// tags is [`check_person_scope`]'s job; an admin may set any.
///
/// Roster replay sees the digest. The keeper checks the signed report before
/// ordering, and the host checks its local capability again before applying.
fn check_host_tags(state: &RosterState, set: &SetHostTags) -> Result<(), RosterError> {
    let host = state
        .machine(&set.installation_id)
        .ok_or(RosterError::Refused("host is not in the roster"))?;
    crate::record::check_tags(&set.tags)?;
    let adds_role = role_tags(&set.tags).any(|tag| host.tags.binary_search(tag).is_err());
    if adds_role && set.capability_report.is_none() {
        return Err(RosterError::Refused(
            "a new role tag needs the host's capability report",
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
/// keeper's acceptance time, exact increment and the machine rules. A
/// claimed host never carries a mesh address or a `WireGuard` key.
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
    if record.mesh_v4.is_some() || record.mesh_v6.is_some() {
        return Err(RosterError::Refused(
            "setup claims cannot assign mesh addresses",
        ));
    }
    // A WireGuard key is what lets a host into the mesh, and a claim has no
    // approver: the keeper alone orders it, and peers cannot check the join
    // key's secret, only its commitment. So a claimed host always starts
    // without one and gets it through the restricted mesh enrollment
    // handshake (D449). Without this rule a keeper that holds a live policy
    // could add a mesh-ready host in one change (#951, #949).
    if record.wireguard_key.is_some() {
        return Err(RosterError::Refused(
            "setup claims cannot carry a WireGuard key",
        ));
    }
    // A host admitted by a join key belongs to the account of the admin who
    // issued the key: that admin chose to let it in (R1-N (b)).
    let issuer = state
        .admins
        .get(&policy.issuer)
        .ok_or(RosterError::Refused("setup policy issuer is not an admin"))?;
    if record.owner != issuer.account_id {
        return Err(RosterError::Refused(
            "a host admitted by a join key belongs to the key's issuer",
        ));
    }
    if policy.allowed_kinds & record.kind.mask_bit() == 0 {
        return Err(RosterError::Refused(
            "setup policy does not allow this host kind",
        ));
    }
    if policy.allowed_modes & record.mode.mask_bit() == 0 {
        return Err(RosterError::Refused(
            "setup policy does not allow this install mode",
        ));
    }
    if record.tags != policy.tags {
        return Err(RosterError::Refused(
            "host tags differ from the setup policy",
        ));
    }
    check_new_machine(state, record)
}

/// Apply a change that [`check_change`] and [`check_order`] accepted.
pub(crate) fn commit_change(state: &mut RosterState, delta: &Delta, digest: Digest) {
    // Read before the match: RemoveAccount may retire the approving key.
    let approving_account = match &delta.approver {
        Some(Approver::Admin(id)) => state.admin(id).map(|admin| admin.account_id),
        _ => None,
    };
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
            retire_person(state, account);
            give_kept_devices(state, account, approving_account);
        }
        Operation::AddPerson(record) => {
            // check_change refused an account that already has a key.
            if let Err(at) = state.person_index(&record.account_id) {
                state.people.insert(at, record.clone());
                state.person_changes.insert(at, 0);
            }
        }
        // A person key goes alone only while another key of the account
        // stays (`check_admin_scope`), so the devices stay with the account.
        Operation::RemovePerson(account) => retire_person(state, account),
        Operation::ReplaceMachineKey(replacement) => replace_machine_key(
            state,
            replacement.installation_id,
            &replacement.identity_key,
            replacement.wireguard_key,
        ),
        Operation::RotateHostKey(rotation) => replace_machine_key(
            state,
            rotation.installation_id,
            &rotation.identity_key,
            rotation.wireguard_key,
        ),
        Operation::SetHostTags(set) => {
            // Only the tags change, so the key indexes stay as they are.
            if let Some(record) = state.machines.get_mut(&set.installation_id) {
                Arc::make_mut(record).tags.clone_from(&set.tags);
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
    // check_person_scope kept the count below its limit.
    if let Some(Approver::Person(account)) = &delta.approver
        && let Ok(at) = state.person_index(account)
    {
        state.person_changes[at] = state.person_changes[at].saturating_add(1);
    }
    state.generation = delta.header.generation;
    state.head = digest;
}

/// Move a machine to the retired set with its keys.
fn retire_machine(state: &mut RosterState, id: &InstallationId) {
    if let Some(record) = state.machines.remove(id) {
        state.offline_admissions.remove(id);
        state.forget_mesh_addresses(&record);
        let half = record.identity_key.ed25519_half();
        let rho = record.identity_key.mldsa_rho();
        state.by_identity.remove(&half);
        state.by_mldsa.remove(&rho);
        if let Some(wg) = record.wireguard_key {
            state.by_wireguard.remove(&wg);
        }
        let entry = Retirement {
            installation_id: *id,
            identity_ed25519: half,
            identity_mldsa: rho,
            wireguard_key: record.wireguard_key.unwrap_or([0; 32]),
        };
        state.retire_host_keys(&entry);
        state.retired_machines.insert(*id, entry);
    }
}

/// Swap a live host's keys and retire the old ones in
/// [`RosterState::replaced_machine_keys`], for a recovery or a rotation.
/// Owner, kind, mode, mesh addresses and tags stay. The offline-removal
/// permission of a setup host stays too: it is tied to the installation,
/// not to its key.
fn replace_machine_key(
    state: &mut RosterState,
    id: InstallationId,
    identity_key: &CompositeKey,
    wireguard_key: Option<[u8; 32]>,
) {
    let Some(old) = state.machines.remove(&id) else {
        return;
    };
    let mut record = Arc::unwrap_or_clone(old);
    // insert_machine below puts the unchanged addresses back.
    state.forget_mesh_addresses(&record);
    let half = record.identity_key.ed25519_half();
    let rho = record.identity_key.mldsa_rho();
    state.by_identity.remove(&half);
    state.by_mldsa.remove(&rho);
    if let Some(wg) = record.wireguard_key {
        state.by_wireguard.remove(&wg);
    }
    let entry = Retirement {
        installation_id: id,
        identity_ed25519: half,
        identity_mldsa: rho,
        wireguard_key: record.wireguard_key.unwrap_or([0; 32]),
    };
    // check_change refused any key that was ever retired, so all are new.
    state.retire_host_keys(&entry);
    state.replaced_machine_keys.push(entry);
    record.identity_key = identity_key.clone();
    record.wireguard_key = wireguard_key;
    state.insert_machine(record);
}

/// Move the live devices a removed account still owns to the account of the
/// admin who approved the removal (D531, owner 2026-12-13, #951 A4″).
///
/// When an account is removed and "Also remove their devices" is unticked,
/// the devices stay (D-M3), and they need an owner who answers for them. kayg
/// chose the removing admin. The rejected options were leaving them frozen,
/// and letting every admin open them. Moving the owner also means a re-added
/// person starts with no devices, so a new person key never inherits the old
/// one's (#976).
///
/// Only `RemoveAccount` moves them. Removing one key of an account whose
/// other key stays moves nothing, and removing its last key alone is refused
/// (`check_admin_scope`, Astra review of #951 A4″).
///
/// Nothing moves when there is no approving admin, or when the admin removes
/// their own account (`check_admin_scope` refuses that while devices
/// remain). Retired devices keep the owner they had. Every verifier makes the same move from the same
/// signed change, so the result needs no new field in the roster.
fn give_kept_devices(
    state: &mut RosterState,
    removed: &crate::ids::AccountId,
    approving_account: Option<crate::ids::AccountId>,
) {
    let Some(new_owner) = approving_account.filter(|account| account != removed) else {
        return;
    };
    for record in state.machines.values_mut() {
        if record.owner == *removed {
            Arc::make_mut(record).owner = new_owner;
        }
    }
}

/// Remove a person's signing key and retire it, so it never signs again
/// and cannot be added back.
fn retire_person(state: &mut RosterState, account: &crate::ids::AccountId) {
    if let Ok(at) = state.person_index(account) {
        let old = state.people.remove(at);
        state.person_changes.remove(at);
        state.retire_signing_key(&old.key);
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
            owner: AccountId::random().unwrap(),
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

    /// A mesh address is held by one live device at a time: an add that
    /// repeats a live device's IPv4 or IPv6 address is refused, a fresh
    /// address or none at all passes, a removed device's address is free
    /// again, and a state with a shared address fails its invariants.
    #[test]
    fn a_live_mesh_address_is_never_given_twice() {
        let (mut state, mut held) = state_with_machine();
        state.machines.remove(&held.installation_id);
        held.mesh_v4 = Some([100, 64, 0, 2]);
        held.mesh_v6 = Some([0xfd; 16]);
        state.insert_machine(held.clone());
        state.check_invariants().unwrap();

        let with = |v4: Option<[u8; 4]>, v6: Option<[u8; 16]>| {
            let mut record = machine(fresh_key());
            record.mesh_v4 = v4;
            record.mesh_v6 = v6;
            Operation::AddMachine(record)
        };
        let refused = Err(RosterError::Refused(
            "mesh address is held by another device",
        ));
        assert_eq!(
            check_operation(&state, &with(held.mesh_v4, None), None),
            refused
        );
        assert_eq!(
            check_operation(&state, &with(None, held.mesh_v6), None),
            refused
        );
        assert_eq!(
            check_operation(&state, &with(Some([100, 64, 0, 3]), held.mesh_v6), None),
            refused
        );
        assert!(
            check_operation(&state, &with(Some([100, 64, 0, 3]), Some([0xfe; 16])), None).is_ok()
        );
        assert!(check_operation(&state, &with(None, None), None).is_ok());

        let mut twin = machine(fresh_key());
        twin.mesh_v4 = held.mesh_v4;
        let mut shared = state.clone();
        shared.insert_machine(twin);
        assert_eq!(
            shared.check_invariants(),
            Err(RosterError::Refused(
                "two live machines share a mesh address"
            ))
        );

        retire_machine(&mut state, &held.installation_id);
        assert!(check_operation(&state, &with(held.mesh_v4, held.mesh_v6), None).is_ok());
    }

    /// F8 for key replacements: the old keys take a retirement entry, so at
    /// the limit a replacement is refused like an add, and a removal of the
    /// host still fits. Below the limit the replacement applies and keeps
    /// every invariant.
    #[test]
    fn a_full_retired_list_refuses_key_replacements() {
        let (mut state, record) = state_with_machine();
        let replace = Operation::ReplaceMachineKey(MachineKeyReplacement {
            installation_id: record.installation_id,
            identity_key: fresh_key(),
            wireguard_key: Some([7; 32]),
        });
        assert!(check_operation(&state, &replace, None).is_ok());
        let Operation::ReplaceMachineKey(replacement) = &replace else {
            unreachable!()
        };
        replace_machine_key(
            &mut state,
            replacement.installation_id,
            &replacement.identity_key,
            replacement.wireguard_key,
        );
        state.check_invariants().unwrap();
        assert_eq!(state.replaced_machine_keys.len(), 1);
        assert_eq!(state.host_entries(), 2);

        for n in 0..limits::MAX_RETIRED_MACHINES - 2 {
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
        let again = Operation::ReplaceMachineKey(MachineKeyReplacement {
            installation_id: record.installation_id,
            identity_key: fresh_key(),
            wireguard_key: None,
        });
        assert!(matches!(
            check_operation(&state, &again, None),
            Err(RosterError::OverLimit(_))
        ));
        let remove = Operation::RemoveMachine(record.installation_id);
        assert!(check_operation(&state, &remove, None).is_ok());
    }

    /// A person's change budget: the last allowed change passes, the next
    /// one is refused, and an admin is never limited by it.
    #[test]
    fn a_person_is_refused_past_their_change_budget() {
        let (mut state, _) = state_with_machine();
        let person = crate::person::LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
        let account = person.record().account_id;
        state.people.push(person.record());
        state
            .person_changes
            .push(limits::MAX_PERSON_HOST_CHANGES - 1);
        state.check_invariants().unwrap();
        let mut record = machine(fresh_key());
        record.owner = account;
        let add = Operation::AddMachine(record);
        assert!(check_person_scope(&state, &add, &account).is_ok());
        state.person_changes[0] = limits::MAX_PERSON_HOST_CHANGES;
        assert!(matches!(
            check_person_scope(&state, &add, &account),
            Err(RosterError::OverLimit(_))
        ));
        assert!(check_operation(&state, &add, None).is_ok());
    }

    /// Ed25519 halves, ML-DSA rhos and `WireGuard` keys are checked only
    /// against keys of their own kind: equal bytes across kinds are not a
    /// reuse, so the snapshot checks accept them.
    #[test]
    fn key_kinds_are_checked_apart() {
        let (mut state, record) = state_with_machine();
        let admin_key = state.admins.values().next().unwrap().key.clone();
        let [ed25519, rho] = admin_key.halves();
        let id = InstallationId::random().unwrap();
        state.retired_machines.insert(
            id,
            Retirement {
                installation_id: id,
                identity_ed25519: fresh_key().ed25519_half(),
                identity_mldsa: fresh_key().mldsa_rho(),
                wireguard_key: ed25519,
            },
        );
        state.retire_host_keys(&state.retired_machines[&id].clone());
        state.check_invariants().unwrap();
        let mut host = machine(fresh_key());
        host.wireguard_key = Some(rho);
        assert!(check_new_machine(&state, &host).is_ok());
        let mut taken = machine(fresh_key());
        taken.wireguard_key = Some(ed25519);
        assert!(check_new_machine(&state, &taken).is_err());
        assert!(state.key_in_use(&record.identity_key));
    }
}
