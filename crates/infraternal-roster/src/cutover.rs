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

use crate::build::GenesisBuilder;
use crate::ids::DeploymentId;
use crate::object::{RawSignature, contexts, machine_statement, verify_with};
use crate::record::MachineRecord;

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
    /// Its record breaks a field rule or reuses a key or ID already taken.
    InvalidRecord,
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
}

/// Split an inventory into proven machines and machines set aside.
///
/// Duplicate installation IDs, identity keys or `WireGuard` keys are set
/// aside after the first, so one machine cannot shadow another.
#[must_use]
pub fn plan_genesis(deployment: DeploymentId, inventory: Vec<InventoryEntry>) -> GenesisPlan {
    let mut builder = GenesisBuilder::new(deployment);
    let mut admitted = Vec::new();
    let mut set_aside = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut keys = std::collections::HashSet::new();
    for entry in inventory {
        let Some(proof) = &entry.proof else {
            set_aside.push((entry, SetAside::NoProof));
            continue;
        };
        let record = &entry.record;
        let wg_unique = record.wireguard_key.is_none_or(|wg| !keys.contains(&wg));
        if record.check_fields().is_err()
            || record.identity_key.parse().is_err()
            || ids.contains(&record.installation_id)
            || keys.contains(&record.identity_key.ed25519_half())
            || !wg_unique
        {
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
        ids.insert(record.installation_id);
        keys.insert(record.identity_key.ed25519_half());
        if let Some(wg) = record.wireguard_key {
            keys.insert(wg);
        }
        builder = builder.machine(record.clone());
        admitted.push(entry.record);
    }
    GenesisPlan {
        builder,
        admitted,
        set_aside,
    }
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
