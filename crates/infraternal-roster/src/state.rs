//! The verified roster at one generation, with the indexes peers look up.
//!
//! A [`RosterState`] is only ever built by verifying a genesis, loading a
//! digest-pinned checkpoint, or applying a verified change to an earlier
//! state. Readers share it as `Arc<RosterState>`: a connection check is a
//! hash-map lookup plus a key comparison, with no signature and no disk
//! access (design "Connection and `WireGuard` checks", step 2).
//!
//! Invariants every state holds (checked by [`RosterState::check_invariants`]
//! for snapshots and kept by every operation):
//!
//! - at least one administrator key and exactly one keeper delegation;
//! - every key half (the Ed25519 half and the ML-DSA rho, see
//!   [`CompositeKey::halves`]) is used by at most one live admin, delegation
//!   or machine, and never by a retired machine, admin or delegation key;
//! - every `WireGuard` key belongs to at most one live machine, never to a
//!   retired one;
//! - no live machine, admin, delegation or policy ID is also retired;
//! - live plus retired items of each kind stay within the retired limits,
//!   so a removal always fits and only adds are refused at the limit;
//! - every setup policy's issuer is a live admin, and its use count is within
//!   its limit;
//! - every count is within [`crate::limits`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use crate::codec::{Reader, Writer, check_ascending};
use crate::error::{DecodeError, RosterError};
use crate::ids::{AdminId, DelegationId, DeploymentId, Digest, InstallationId, PolicyId};
use crate::limits;
use crate::record::{
    AdminRecord, CompositeKey, Delegation, MachineRecord, Retirement, Role, SetupPolicy,
};

/// One setup policy with its committed use count and last claim time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyState {
    /// The admin-signed policy.
    pub policy: SetupPolicy,
    /// Claims committed under it. Never decreases, even when an admitted
    /// machine is removed.
    pub uses: u32,
    /// The latest acceptance time for this policy, or zero before its first use.
    pub(crate) last_use_at: u64,
}

impl PolicyState {
    /// The current exclusive deadline, derived from the policy and committed claims.
    #[must_use]
    pub fn deadline(&self) -> u64 {
        if self.uses == 0 {
            self.policy.initial_deadline
        } else {
            self.policy.deadline_after(self.last_use_at)
        }
    }
}

/// The signed removal permission copied from a policy when a machine is admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OfflineAdmission {
    /// The policy that admitted this installation.
    pub(crate) policy_id: PolicyId,
    /// The earliest possible start of its offline window.
    pub(crate) admitted_at: u64,
    /// The uninterrupted offline interval authorized by the policy.
    pub(crate) offline_seconds: NonZeroU32,
}

/// The verified roster at one generation.
#[derive(Debug, Clone)]
pub struct RosterState {
    /// The deployment every object of this roster names.
    pub(crate) deployment: DeploymentId,
    /// Generation of the head this state results from.
    pub(crate) generation: u64,
    /// Digest of that head (the genesis digest at generation 0).
    pub(crate) head: Digest,
    /// Highest keeper time recorded by a committed setup claim or offline removal.
    pub(crate) last_accepted_at: u64,
    /// Administrator device keys.
    pub(crate) admins: BTreeMap<AdminId, AdminRecord>,
    /// Service delegations.
    pub(crate) delegations: BTreeMap<crate::ids::DelegationId, Delegation>,
    /// Live machines, shared so cloning a state for copy-on-write is cheap.
    pub(crate) machines: BTreeMap<InstallationId, Arc<MachineRecord>>,
    /// Reverse index: identity key's Ed25519 half to installation.
    pub(crate) by_identity: HashMap<[u8; 32], InstallationId>,
    /// ML-DSA rhos of live machine identity keys, for reuse checks.
    pub(crate) by_mldsa: HashSet<[u8; 32]>,
    /// Reverse index: `WireGuard` key to installation.
    pub(crate) by_wireguard: HashMap<[u8; 32], InstallationId>,
    /// Active setup policies.
    pub(crate) policies: BTreeMap<PolicyId, PolicyState>,
    /// Removal permissions of live ephemeral machines. A policy revocation stops new uses.
    pub(crate) offline_admissions: BTreeMap<InstallationId, OfflineAdmission>,
    /// Retired installations.
    pub(crate) retired_machines: BTreeMap<InstallationId, Retirement>,
    /// Lookup set of every retired key half: identity halves and
    /// `WireGuard` keys of retired machines, and both halves of retired
    /// admin and delegation keys. Derived from the lists, never encoded.
    pub(crate) retired_keys: HashSet<[u8; 32]>,
    /// Retired policy IDs.
    pub(crate) retired_policies: BTreeSet<PolicyId>,
    /// Retired admin key IDs.
    pub(crate) retired_admins: BTreeSet<AdminId>,
    /// Retired delegation IDs: withdrawn delegations and replaced keepers.
    /// A retired ID never returns, so subkeys signed under it stay dead.
    pub(crate) retired_delegations: BTreeSet<DelegationId>,
    /// Removed admin keys and withdrawn or replaced delegation keys, in
    /// [`CompositeKey::retired_form`].
    pub(crate) retired_signing_keys: BTreeSet<[u8; 64]>,
}

impl RosterState {
    /// The deployment ID.
    #[must_use]
    pub fn deployment(&self) -> DeploymentId {
        self.deployment
    }

    /// Generation of the head.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Digest of the head.
    #[must_use]
    pub fn head(&self) -> Digest {
        self.head
    }

    /// The head as the tuple peers exchange on reconnect.
    #[must_use]
    pub fn head_tuple(&self) -> crate::gossip::HeadTuple {
        crate::gossip::HeadTuple {
            deployment: self.deployment,
            generation: self.generation,
            digest: self.head,
        }
    }

    /// Highest keeper acceptance time committed by a setup claim.
    #[must_use]
    pub fn last_accepted_at(&self) -> u64 {
        self.last_accepted_at
    }

    /// Look up a live machine by its installation ID (a dialer's expected
    /// peer).
    #[must_use]
    pub fn machine(&self, id: &InstallationId) -> Option<&MachineRecord> {
        self.machines.get(id).map(AsRef::as_ref)
    }

    /// Look up a live machine by the Ed25519 half of a presented identity
    /// key (an incoming raw-key handshake). Callers must still compare the
    /// full key with [`RosterState::authorizes`].
    #[must_use]
    pub fn machine_by_identity(&self, ed25519_half: &[u8; 32]) -> Option<&MachineRecord> {
        self.by_identity
            .get(ed25519_half)
            .and_then(|id| self.machine(id))
    }

    /// Look up a live machine by its `WireGuard` key.
    #[must_use]
    pub fn machine_by_wireguard(&self, key: &[u8; 32]) -> Option<&MachineRecord> {
        self.by_wireguard.get(key).and_then(|id| self.machine(id))
    }

    /// True when `expected` is live and `presented` is exactly its identity
    /// key. This is the whole per-connection roster check: no signature, no
    /// disk access. The transport still proves the peer holds the key.
    #[must_use]
    pub fn authorizes(&self, expected: &InstallationId, presented: &CompositeKey) -> bool {
        self.machines
            .get(expected)
            .is_some_and(|record| record.identity_key == *presented)
    }

    /// Number of live machines.
    #[must_use]
    pub fn machine_count(&self) -> usize {
        self.machines.len()
    }

    /// Iterate live machines in installation ID order.
    pub fn machines(&self) -> impl Iterator<Item = &MachineRecord> {
        self.machines.values().map(AsRef::as_ref)
    }

    /// True when the installation ID was removed and can never return.
    #[must_use]
    pub fn is_retired(&self, id: &InstallationId) -> bool {
        self.retired_machines.contains_key(id)
    }

    /// Look up an administrator key.
    #[must_use]
    pub fn admin(&self, id: &AdminId) -> Option<&AdminRecord> {
        self.admins.get(id)
    }

    /// Iterate administrator keys in ID order.
    pub fn admins(&self) -> impl Iterator<Item = &AdminRecord> {
        self.admins.values()
    }

    /// The one keeper delegation.
    ///
    /// # Panics
    ///
    /// Never: every constructor and operation keeps exactly one keeper.
    #[must_use]
    pub fn keeper(&self) -> &Delegation {
        self.delegations
            .values()
            .find(|d| d.role == Role::Keeper)
            .unwrap_or_else(|| unreachable!("roster invariant: exactly one keeper"))
    }

    /// Look up a delegation by ID.
    #[must_use]
    pub fn delegation(&self, id: &crate::ids::DelegationId) -> Option<&Delegation> {
        self.delegations.get(id)
    }

    /// Iterate delegations in ID order.
    pub fn delegations(&self) -> impl Iterator<Item = &Delegation> {
        self.delegations.values()
    }

    /// Look up an active setup policy and its use count.
    #[must_use]
    pub fn policy(&self, id: &PolicyId) -> Option<&PolicyState> {
        self.policies.get(id)
    }

    /// True when either half of `key` (Ed25519 half or ML-DSA rho) is used
    /// by any live key or was ever retired.
    pub(crate) fn key_in_use(&self, key: &CompositeKey) -> bool {
        let [ed25519, rho] = key.halves();
        let shares = |other: &CompositeKey| {
            let [e, m] = other.halves();
            e == ed25519 || m == rho
        };
        self.by_identity.contains_key(&ed25519)
            || self.by_mldsa.contains(&rho)
            || self.retired_keys.contains(&ed25519)
            || self.retired_keys.contains(&rho)
            || self.admins.values().any(|a| shares(&a.key))
            || self.delegations.values().any(|d| shares(&d.key))
    }

    /// Move a removed admin or delegation key to the retired list, so
    /// neither half can enter the roster again.
    pub(crate) fn retire_signing_key(&mut self, key: &CompositeKey) {
        for half in key.halves() {
            self.retired_keys.insert(half);
        }
        self.retired_signing_keys.insert(key.retired_form());
    }

    /// True when one more admin or delegation key still leaves room to
    /// retire every live one later.
    pub(crate) fn signing_key_room(&self) -> bool {
        self.retired_signing_keys.len() + self.admins.len() + self.delegations.len()
            < limits::MAX_RETIRED_IDS
    }

    /// Build an empty state for genesis assembly. Callers fill it and then
    /// call [`RosterState::check_invariants`].
    pub(crate) fn empty(deployment: DeploymentId) -> Self {
        Self {
            deployment,
            generation: 0,
            head: Digest::ZERO,
            last_accepted_at: 0,
            admins: BTreeMap::new(),
            delegations: BTreeMap::new(),
            machines: BTreeMap::new(),
            by_identity: HashMap::new(),
            by_mldsa: HashSet::new(),
            by_wireguard: HashMap::new(),
            policies: BTreeMap::new(),
            offline_admissions: BTreeMap::new(),
            retired_machines: BTreeMap::new(),
            retired_keys: HashSet::new(),
            retired_policies: BTreeSet::new(),
            retired_admins: BTreeSet::new(),
            retired_delegations: BTreeSet::new(),
            retired_signing_keys: BTreeSet::new(),
        }
    }

    /// Insert a machine and its index entries. Callers check uniqueness
    /// first; this only keeps the indexes in step with the map.
    pub(crate) fn insert_machine(&mut self, record: MachineRecord) {
        let id = record.installation_id;
        self.by_identity
            .insert(record.identity_key.ed25519_half(), id);
        self.by_mldsa.insert(record.identity_key.mldsa_rho());
        if let Some(wg) = record.wireguard_key {
            self.by_wireguard.insert(wg, id);
        }
        self.machines.insert(id, Arc::new(record));
    }

    /// Append the canonical state body shared by genesis and checkpoints.
    pub(crate) fn write_body(&self, w: &mut Writer) {
        w.u64(self.last_accepted_at);
        w.u16(count16(self.admins.len()));
        for admin in self.admins.values() {
            admin.write(w);
        }
        w.u16(count16(self.delegations.len()));
        for delegation in self.delegations.values() {
            delegation.write(w);
        }
        w.u32(count32(self.machines.len()));
        for machine in self.machines.values() {
            machine.write(w);
        }
        w.u16(count16(self.policies.len()));
        for policy in self.policies.values() {
            policy.policy.write(w);
            w.u32(policy.uses);
            w.u64(policy.last_use_at);
        }
        w.u32(count32(self.offline_admissions.len()));
        for (id, admission) in &self.offline_admissions {
            w.raw(&id.0);
            w.raw(&admission.policy_id.0);
            w.u64(admission.admitted_at);
            w.u32(admission.offline_seconds.get());
        }
        w.u32(count32(self.retired_machines.len()));
        for retired in self.retired_machines.values() {
            retired.write(w);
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

    /// Bytes the body will take, for buffer sizing.
    pub(crate) fn body_size_hint(&self) -> usize {
        64 + self.admins.len() * limits::ADMIN_RECORD_BYTES
            + self.delegations.len() * limits::DELEGATION_BYTES
            + self.machines.len() * (limits::MACHINE_RECORD_MIN_BYTES + 64)
            + self.policies.len() * (limits::SETUP_POLICY_MIN_BYTES + 64)
            + self.offline_admissions.len() * limits::OFFLINE_ADMISSION_BYTES
            + self.retired_machines.len() * Retirement::BYTES
            + (self.retired_policies.len()
                + self.retired_admins.len()
                + self.retired_delegations.len())
                * 16
            + self.retired_signing_keys.len() * 64
    }

    /// Read a canonical state body and check every invariant.
    ///
    /// # Errors
    ///
    /// [`RosterError::Decode`] for non-canonical bytes, or the invariant
    /// that fails.
    pub(crate) fn read_body(
        r: &mut Reader<'_>,
        deployment: DeploymentId,
        generation: u64,
        head: Digest,
    ) -> Result<Self, RosterError> {
        let mut state = Self::empty(deployment);
        state.generation = generation;
        state.head = head;
        state.last_accepted_at = r.u64()?;

        let count = usize::from(r.u16()?);
        r.check_count(
            count,
            limits::MAX_ADMINS,
            limits::ADMIN_RECORD_BYTES,
            "admins",
        )?;
        let mut admins = Vec::with_capacity(count);
        for _ in 0..count {
            admins.push(AdminRecord::read(r)?);
        }
        check_ascending(admins.iter().map(|a| a.admin_id), "admins")?;
        state.admins = admins.into_iter().map(|a| (a.admin_id, a)).collect();

        let count = usize::from(r.u16()?);
        r.check_count(
            count,
            limits::MAX_DELEGATIONS,
            limits::DELEGATION_BYTES,
            "delegations",
        )?;
        let mut delegations = Vec::with_capacity(count);
        for _ in 0..count {
            delegations.push(Delegation::read(r)?);
        }
        check_ascending(delegations.iter().map(|d| d.delegation_id), "delegations")?;
        state.delegations = delegations
            .into_iter()
            .map(|d| (d.delegation_id, d))
            .collect();

        let count = usize::try_from(r.u32()?).map_err(|_| DecodeError::OverLimit("machines"))?;
        r.check_count(
            count,
            limits::MAX_MACHINES,
            limits::MACHINE_RECORD_MIN_BYTES,
            "machines",
        )?;
        let mut previous: Option<InstallationId> = None;
        for _ in 0..count {
            let record = MachineRecord::read(r)?;
            if previous.is_some_and(|p| p >= record.installation_id) {
                return Err(DecodeError::Unsorted("machines").into());
            }
            previous = Some(record.installation_id);
            let half = record.identity_key.ed25519_half();
            if state.by_identity.contains_key(&half)
                || state.by_mldsa.contains(&record.identity_key.mldsa_rho())
            {
                return Err(RosterError::Refused("duplicate machine identity key"));
            }
            if let Some(wg) = record.wireguard_key
                && state.by_wireguard.contains_key(&wg)
            {
                return Err(RosterError::Refused("duplicate WireGuard key"));
            }
            record.check_fields()?;
            state.insert_machine(record);
        }

        let count = usize::from(r.u16()?);
        r.check_count(
            count,
            limits::MAX_SETUP_POLICIES,
            limits::SETUP_POLICY_MIN_BYTES,
            "setup policies",
        )?;
        let mut policies = Vec::with_capacity(count);
        for _ in 0..count {
            let policy = SetupPolicy::read(r)?;
            let uses = r.u32()?;
            let last_use_at = r.u64()?;
            policies.push(PolicyState {
                policy,
                uses,
                last_use_at,
            });
        }
        check_ascending(
            policies.iter().map(|p| p.policy.policy_id),
            "setup policies",
        )?;
        state.policies = policies
            .into_iter()
            .map(|p| (p.policy.policy_id, p))
            .collect();

        let count =
            usize::try_from(r.u32()?).map_err(|_| DecodeError::OverLimit("offline admissions"))?;
        r.check_count(
            count,
            state.machines.len(),
            limits::OFFLINE_ADMISSION_BYTES,
            "offline admissions",
        )?;
        let mut previous = None;
        for _ in 0..count {
            let id = InstallationId(r.array()?);
            if previous.is_some_and(|last| last >= id) {
                return Err(DecodeError::Unsorted("offline admissions").into());
            }
            previous = Some(id);
            let policy_id = PolicyId(r.array()?);
            let admitted_at = r.u64()?;
            let offline_seconds = NonZeroU32::new(r.u32()?)
                .ok_or(DecodeError::InvalidValue("zero offline window"))?;
            state.offline_admissions.insert(
                id,
                OfflineAdmission {
                    policy_id,
                    admitted_at,
                    offline_seconds,
                },
            );
        }

        let count = usize::try_from(r.u32()?).map_err(|_| DecodeError::OverLimit("retired"))?;
        r.check_count(
            count,
            limits::MAX_RETIRED_MACHINES,
            Retirement::BYTES,
            "retired machines",
        )?;
        let mut retired = Vec::with_capacity(count);
        for _ in 0..count {
            retired.push(Retirement::read(r)?);
        }
        check_ascending(
            retired.iter().map(|x| x.installation_id),
            "retired machines",
        )?;
        for item in retired {
            state.retired_keys.insert(item.identity_ed25519);
            state.retired_keys.insert(item.identity_mldsa);
            if item.wireguard_key != [0; 32] {
                state.retired_keys.insert(item.wireguard_key);
            }
            state.retired_machines.insert(item.installation_id, item);
        }

        state.retired_policies = read_ids(r, "retired policies")?
            .into_iter()
            .map(PolicyId)
            .collect();
        state.retired_admins = read_ids(r, "retired admins")?
            .into_iter()
            .map(AdminId)
            .collect();
        state.retired_delegations = read_ids(r, "retired delegations")?
            .into_iter()
            .map(DelegationId)
            .collect();

        let count =
            usize::try_from(r.u32()?).map_err(|_| DecodeError::OverLimit("retired keys"))?;
        r.check_count(count, limits::MAX_RETIRED_IDS, 64, "retired keys")?;
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            keys.push(r.array::<64>()?);
        }
        check_ascending(keys.iter(), "retired keys")?;
        for key in keys {
            let (ed25519, rho) = key.split_at(32);
            for half in [ed25519, rho] {
                let mut bytes = [0; 32];
                bytes.copy_from_slice(half);
                state.retired_keys.insert(bytes);
            }
            state.retired_signing_keys.insert(key);
        }

        state.check_invariants()?;
        Ok(state)
    }

    /// Check the cross-record invariants listed in the module docs.
    ///
    /// # Errors
    ///
    /// [`RosterError::Refused`] naming the first invariant that fails.
    pub(crate) fn check_invariants(&self) -> Result<(), RosterError> {
        if self.admins.is_empty() {
            return Err(RosterError::Refused("roster has no administrator"));
        }
        if self
            .delegations
            .values()
            .filter(|d| d.role == Role::Keeper)
            .count()
            != 1
        {
            return Err(RosterError::Refused("roster needs exactly one keeper"));
        }
        self.check_room()?;
        let mut halves = HashSet::with_capacity(2 * (self.admins.len() + self.delegations.len()));
        for half in self
            .admins
            .values()
            .map(|a| &a.key)
            .chain(self.delegations.values().map(|d| &d.key))
            .flat_map(CompositeKey::halves)
        {
            if !halves.insert(half)
                || self.by_identity.contains_key(&half)
                || self.by_mldsa.contains(&half)
            {
                return Err(RosterError::Refused("a key is used twice"));
            }
            if self.retired_keys.contains(&half) {
                return Err(RosterError::Refused("a live key is retired"));
            }
        }
        if self.by_mldsa.len() != self.machines.len() {
            return Err(RosterError::Refused("duplicate machine identity key"));
        }
        for (half, id) in &self.by_identity {
            if self.retired_keys.contains(half) || self.retired_machines.contains_key(id) {
                return Err(RosterError::Refused(
                    "a live machine uses a retired ID or key",
                ));
            }
        }
        if self.by_mldsa.iter().any(|m| self.retired_keys.contains(m)) {
            return Err(RosterError::Refused("a live machine uses a retired key"));
        }
        if self
            .delegations
            .keys()
            .any(|d| self.retired_delegations.contains(d))
        {
            return Err(RosterError::Refused("a live delegation ID is retired"));
        }
        if self
            .by_wireguard
            .keys()
            .any(|k| self.retired_keys.contains(k))
        {
            return Err(RosterError::Refused(
                "a live machine uses a retired WireGuard key",
            ));
        }
        if self.admins.keys().any(|a| self.retired_admins.contains(a)) {
            return Err(RosterError::Refused("a live admin key is retired"));
        }
        for (id, policy) in &self.policies {
            if self.retired_policies.contains(id) {
                return Err(RosterError::Refused("a live setup policy is retired"));
            }
            if !self.admins.contains_key(&policy.policy.issuer) {
                return Err(RosterError::Refused("setup policy issuer is not an admin"));
            }
            if policy.policy.max_uses != 0 && policy.uses > policy.policy.max_uses {
                return Err(RosterError::Refused("setup policy over its use limit"));
            }
            if (policy.uses == 0 && policy.last_use_at != 0)
                || (policy.uses != 0
                    && (policy.last_use_at < policy.policy.not_before
                        || policy.last_use_at >= policy.policy.not_after
                        || policy.last_use_at > self.last_accepted_at))
            {
                return Err(RosterError::Refused("invalid setup policy last use"));
            }
            crate::record::check_tags(&policy.policy.tags)?;
        }
        for (id, admission) in &self.offline_admissions {
            if !self.machines.contains_key(id)
                || admission.admitted_at > self.last_accepted_at
                || !limits::setup_offline_window(admission.offline_seconds.get())
            {
                return Err(RosterError::Refused("invalid offline admission"));
            }
            match self.policies.get(&admission.policy_id) {
                Some(entry) if entry.policy.offline_seconds == Some(admission.offline_seconds) => {}
                None if self.retired_policies.contains(&admission.policy_id) => {}
                _ => return Err(RosterError::Refused("offline admission lacks its policy")),
            }
        }
        Ok(())
    }
}

impl RosterState {
    /// Check that live plus retired items of each kind fit the retired
    /// limits, the invariant that lets every removal succeed.
    fn check_room(&self) -> Result<(), RosterError> {
        let ids = limits::MAX_RETIRED_IDS;
        if self.machines.len() + self.retired_machines.len() > limits::MAX_RETIRED_MACHINES
            || self.admins.len() + self.retired_admins.len() > ids
            || self.policies.len() + self.retired_policies.len() > ids
            || self.delegations.len() + self.retired_delegations.len() > ids
            || self.admins.len() + self.delegations.len() + self.retired_signing_keys.len() > ids
        {
            return Err(RosterError::OverLimit("live plus retired items"));
        }
        Ok(())
    }
}

/// Read a list of retired 16-byte IDs with a 32-bit count.
fn read_ids(r: &mut Reader<'_>, what: &'static str) -> Result<Vec<[u8; 16]>, DecodeError> {
    let count = usize::try_from(r.u32()?).map_err(|_| DecodeError::OverLimit(what))?;
    r.check_count(count, limits::MAX_RETIRED_IDS, 16, what)?;
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(r.array::<16>()?);
    }
    check_ascending(ids.iter(), what)?;
    Ok(ids)
}

/// Narrow a count already bounded by [`crate::limits`] to 16 bits.
fn count16(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

/// Narrow a count already bounded by [`crate::limits`] to 32 bits.
fn count32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}
