//! The one-time switch from the D168 certificate authority to the roster.
//!
//! Design "Lockstep cutover from D168", step 1 and 2: the owner's device
//! builds the genesis from an inventory of existing machines. Each machine
//! generates its D434 composite key locally and proves possession by
//! signing its exact record ([`crate::object::machine_statement`]). The old
//! certificate fingerprint is only a reconciliation hint to show the owner:
//! a CA under coordinator control cannot authorize its own import, so it
//! never admits a machine by itself.
//!
//! [`plan_genesis`] sorts the inventory into machines that proved
//! possession and machines set aside for explicit re-enrollment. The owner
//! reviews the plan, then signs genesis with [`crate::GenesisBuilder`].
//! There is no dual verifier, CA fallback or version negotiation: after the
//! switch, the old CA has no authority (owner, 2026-12-02: no backward
//! compatibility).
//!
//! # Role tags at genesis (#801 U5 §6, owner G6 and K1)
//!
//! [`plan_genesis_with_roles`] also gives role tags. They are the admin's
//! decision, signed with the genesis (a host's possession proof covers the
//! record it asked for; the tags added here are covered by the admin and
//! keeper signatures over genesis, as every role tag is):
//!
//! - Today's role assignments move over silently, with no review step (owner
//!   G6). The caller reads them once from the server's own records and passes
//!   them in [`GenesisRoles::carried`].
//! - `secrets` is never given at genesis (D537 Q3, #1134). Vaults are never
//!   stored on the relay or the server, and genesis holds only the server's own
//!   host, so a genesis `secrets` could only land there. A carried `secrets` is
//!   left out and listed in [`GenesisPlan::roles_left_out`], and a machine whose
//!   own proven record already holds the tag is set aside
//!   ([`SetAside::HoldsSecrets`]) rather than edited: the proof covers the record
//!   as the machine asked for it. A host gets `secrets` only in a later
//!   generation, from an admin.
//!
//! Each host still checks its own capability after the switch and signs
//! applied or refused; a tag here is an assignment, not a promise that the
//! role runs.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::build::GenesisBuilder;
use crate::ids::{DeploymentId, InstallationId};
use crate::object::{RawSignature, contexts, machine_statement, verify_with};
use crate::record::{MachineRecord, check_tags};
use crate::roles::HostRole;

/// One machine in the cutover inventory.
#[derive(Debug, Clone)]
pub struct InventoryEntry {
    /// The record the machine asks to be admitted with, keys made locally.
    pub record: MachineRecord,
    /// The machine's possession proof over its record for this deployment.
    pub proof: Option<RawSignature>,
    /// SHA-256 fingerprint of its D168 certificate, shown to the owner only.
    pub legacy_fingerprint: Option<[u8; 32]>,
}

/// Why a machine was set aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetAside {
    /// It sent no proof (offline, or not upgraded yet).
    NoProof,
    /// Its proof does not verify for this record and deployment.
    BadProof,
    /// Its record breaks a field rule or has an invalid identity key.
    InvalidRecord,
    /// Another entry with a valid proof claims the same installation ID,
    /// identity key half or `WireGuard` key. Every entry in the conflict is
    /// set aside, so no entry can push out another by coming first; the
    /// owner resolves it by re-enrolling the real machine.
    Conflict,
    /// The production genesis takes only the server's own host (join link §9, owner answer
    /// (b)): any other host re-joins through a link, never through genesis.
    RemoteHost,
    /// The production genesis admits hosts only; an entry of any other kind is left out
    /// (join link §9).
    NotAHost,
    /// Its own proven record already holds the `secrets` role tag, which genesis never gives
    /// (D537 Q3, #1134). The record is not edited, because its possession proof covers it
    /// exactly as the machine asked; it is left out instead. The production ceremony then has
    /// no server host and refuses before the admin signs anything.
    HoldsSecrets,
}

/// The reviewed outcome of an inventory.
pub struct GenesisPlan {
    /// Builder holding the admitted machines; add admins and the keeper,
    /// then sign.
    pub builder: GenesisBuilder,
    /// Machines admitted, in inventory order.
    pub admitted: Vec<MachineRecord>,
    /// Machines set aside for explicit re-enrollment after the switch.
    pub set_aside: Vec<(InventoryEntry, SetAside)>,
    /// Roles that could not be added: one that would pass the tag limit, or a
    /// carried `secrets`, which genesis never gives (#1134). The host is admitted
    /// without them; show them to the owner.
    pub roles_left_out: Vec<(InstallationId, HostRole)>,
}

/// The role tags a genesis gives on top of what each machine asked for.
#[derive(Debug, Clone, Default)]
pub struct GenesisRoles {
    /// The server host's own infraternal agent (D436). The production ceremony
    /// needs its answer (`ceremony::sign_offer`); genesis gives it no role of its
    /// own, and never `secrets` (#1134).
    pub server_host: Option<InstallationId>,
    /// Today's assignments, read once from the server (owner G6).
    pub carried: BTreeMap<InstallationId, BTreeSet<HostRole>>,
}

impl GenesisRoles {
    /// Carry today's roles for `host`, given by their contract names
    /// (`relay`, `credential-proxy`, ...), as the server's hint reader
    /// returns them. Returns the names that are not a role, which are not
    /// carried.
    pub fn carry_named<'a>(
        &mut self,
        host: InstallationId,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Vec<&'a str> {
        let mut unknown = Vec::new();
        for name in names {
            match HostRole::ALL.into_iter().find(|role| role.name() == name) {
                Some(role) => {
                    self.carried.entry(host).or_default().insert(role);
                }
                None => unknown.push(name),
            }
        }
        unknown
    }

    /// Every role genesis gives `host`, in a stable order, and whether a carried
    /// `secrets` was left out of it.
    ///
    /// This is the one place a carried `secrets` is removed (D537 Q3, #1134): the
    /// caller lists the omission for the owner, since [`give_roles`] never sees a
    /// role that is not in the set.
    fn for_host(&self, host: InstallationId) -> (BTreeSet<HostRole>, bool) {
        let mut roles = self.carried.get(&host).cloned().unwrap_or_default();
        let secrets_left_out = roles.remove(&HostRole::Secrets);
        (roles, secrets_left_out)
    }
}

/// Split an inventory into proven machines and machines set aside.
///
/// Entries are judged on their own first: a missing proof, a bad record or
/// a proof that does not verify sets that entry aside. Among the entries
/// that remain, any two that share an installation ID, either identity key
/// half or a `WireGuard` key are all set aside as [`SetAside::Conflict`]:
/// inventory order never decides which one is real (#763 F10). An entry
/// without a valid proof cannot cause a conflict.
#[must_use]
pub fn plan_genesis(deployment: DeploymentId, inventory: Vec<InventoryEntry>) -> GenesisPlan {
    plan_genesis_with_roles(deployment, inventory, &GenesisRoles::default())
}

/// [`plan_genesis`], then give each admitted machine its role tags from
/// `roles`; see the module docs. Roles never admit a machine: one that is set
/// aside gets nothing.
#[must_use]
pub fn plan_genesis_with_roles(
    deployment: DeploymentId,
    inventory: Vec<InventoryEntry>,
    roles: &GenesisRoles,
) -> GenesisPlan {
    let mut roles_left_out = Vec::new();
    let mut builder = GenesisBuilder::new(deployment);
    let mut admitted = Vec::new();
    let mut set_aside = Vec::new();
    let mut proven = Vec::new();
    for entry in inventory {
        let Some(proof) = &entry.proof else {
            set_aside.push((entry, SetAside::NoProof));
            continue;
        };
        let record = &entry.record;
        if record.check_fields().is_err() || record.identity_key.parse().is_err() {
            set_aside.push((entry, SetAside::InvalidRecord));
            continue;
        }
        let statement = machine_statement(&deployment, record);
        if verify_with(
            &record.identity_key,
            contexts::MACHINE_POSSESSION,
            &statement.0,
            proof,
            "cutover possession",
        )
        .is_err()
        {
            set_aside.push((entry, SetAside::BadProof));
            continue;
        }
        proven.push(entry);
    }
    // Count every claimed value among proven entries; a value claimed twice
    // puts every entry that claims it in conflict.
    let mut claims: HashMap<Claim, usize> = HashMap::new();
    for entry in &proven {
        for claim in claims_of(&entry.record) {
            *claims.entry(claim).or_default() += 1;
        }
    }
    for entry in proven {
        if claims_of(&entry.record).any(|c| claims.get(&c).copied().unwrap_or(0) > 1) {
            set_aside.push((entry, SetAside::Conflict));
            continue;
        }
        // After conflict counting, so a pre-tagged copy of a machine still puts a clean copy
        // with the same claims in conflict instead of letting it through alone.
        if holds_secrets(&entry.record) {
            set_aside.push((entry, SetAside::HoldsSecrets));
            continue;
        }
        let (given, secrets_left_out) = roles.for_host(entry.record.installation_id);
        if secrets_left_out {
            roles_left_out.push((entry.record.installation_id, HostRole::Secrets));
        }
        let mut record = entry.record.clone();
        give_roles(&mut record, &given, &mut roles_left_out);
        // The final tags are checked, never edited: nothing above may have let `secrets` in.
        if holds_secrets(&record) {
            set_aside.push((entry, SetAside::HoldsSecrets));
            continue;
        }
        builder = builder.machine(record.clone());
        admitted.push(record);
    }
    GenesisPlan {
        builder,
        admitted,
        set_aside,
        roles_left_out,
    }
}

/// Whether `record` holds the `secrets` role tag, which no genesis record may (#1134).
pub(crate) fn holds_secrets(record: &MachineRecord) -> bool {
    record.tags.contains(&HostRole::Secrets.tag())
}

/// Add the tags of `roles` to `record`, keeping its tags sorted and unique.
/// A role that would pass the tag limit is left out and listed instead.
fn give_roles(
    record: &mut MachineRecord,
    roles: &BTreeSet<HostRole>,
    left_out: &mut Vec<(InstallationId, HostRole)>,
) {
    for role in roles {
        let tag = role.tag();
        let Err(at) = record.tags.binary_search(&tag) else {
            continue;
        };
        record.tags.insert(at, tag);
        if check_tags(&record.tags).is_err() {
            record.tags.remove(at);
            left_out.push((record.installation_id, *role));
        }
    }
}

/// One value a machine record claims for itself alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Claim {
    /// Its installation ID.
    Installation([u8; 16]),
    /// One half of its identity key (Ed25519 half or ML-DSA rho).
    KeyHalf([u8; 32]),
    /// Its `WireGuard` key.
    WireGuard([u8; 32]),
}

/// Every value `record` claims for itself alone.
fn claims_of(record: &MachineRecord) -> impl Iterator<Item = Claim> + '_ {
    std::iter::once(Claim::Installation(record.installation_id.0))
        .chain(record.identity_key.halves().into_iter().map(Claim::KeyHalf))
        .chain(record.wireguard_key.map(Claim::WireGuard))
}

/// Sign a machine's cutover possession proof; runs on the machine itself.
///
/// # Errors
///
/// Fails only when signing fails.
pub fn prove_for_cutover(
    deployment: &DeploymentId,
    record: &MachineRecord,
    secret: &infraternal_sig::SecretKey,
) -> Result<RawSignature, infraternal_sig::Error> {
    let statement = machine_statement(deployment, record);
    secret
        .sign(contexts::MACHINE_POSSESSION, &statement.0)
        .map(|s| RawSignature::from_sig(&s))
}

/// [`GenesisRoles::for_host`] on its own, before any signer or verifier runs.
#[cfg(test)]
mod tests {
    use super::*;

    /// Genesis gives the server host nothing of its own and never `secrets` (#1134): an empty
    /// carried set stays empty, `[relay]` stays `[relay]`, and a carried `secrets` is removed
    /// and reported as left out.
    #[test]
    fn for_host_never_gives_secrets() {
        let server = InstallationId([3; 16]);
        let mut roles = GenesisRoles {
            server_host: Some(server),
            ..GenesisRoles::default()
        };
        assert_eq!(roles.for_host(server), (BTreeSet::new(), false));
        roles
            .carried
            .insert(server, BTreeSet::from([HostRole::Relay]));
        assert_eq!(
            roles.for_host(server),
            (BTreeSet::from([HostRole::Relay]), false)
        );
        roles
            .carried
            .insert(server, BTreeSet::from([HostRole::Relay, HostRole::Secrets]));
        assert_eq!(
            roles.for_host(server),
            (BTreeSet::from([HostRole::Relay]), true)
        );
    }
}
