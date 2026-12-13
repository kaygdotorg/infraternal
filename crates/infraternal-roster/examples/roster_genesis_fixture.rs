//! A signed genesis for proofs and harnesses that need real hosts in one roster (#801, D491,
//! D498). TEST ONLY: it never ships and it never runs against a real deployment.
//!
//! A host admits a mesh peer only when the roster it verified lists that peer, and it serves a
//! role such as `relay` only while that roster tags it with the role. A proof that starts real
//! infraternal agents must therefore give each of them one shared roster first. Each agent
//! signs its own record for a fresh deployment (`roster_host_fixture record`, in the
//! infraternal-agent crate), this example puts all of them in one genesis with their role tags
//! and signs it with throwaway admin and keeper keys that exist only for one run, and each agent
//! then keeps that genesis (`roster_host_fixture admit`), which its next normal start loads.
//! It never touches a server or a database.
//!
//! Usage: `roster_genesis_fixture` reads lines on standard input until its end:
//!
//! 1. the deployment ID, standard base64 of 32 bytes (the one the agents signed for);
//! 2. the owner account ID, standard base64 of 16 bytes (the same owner the agents were given);
//!
//! then one entry per host, in any mix of these two forms:
//!
//! - a real host as three lines: its record and its possession proof (both standard base64,
//!   as `roster_host_fixture record` prints them) and the role names to give it,
//!   comma-separated (`relay`, `credential-proxy`, ...), or an empty line for none;
//! - a stand-in host as one line `wireguard <key>`, where `<key>` is the standard base64 of a
//!   32-byte `WireGuard` public key. This example makes a throwaway identity key and record for
//!   it, so a scale harness can list many peers that are not real processes.
//!
//! It writes one line: the generation-zero head tuple and the signed genesis, both standard
//! base64, separated by one space, ready for `roster_host_fixture admit`. It exits non-zero,
//! with the reason on standard error, when an input is malformed, a role name is unknown, or a
//! record's proof does not verify (the host would be set aside, so the roster is not the one
//! the proof asked for).
//!
//! It builds only with the `test-only-roster-genesis` feature and only with debug assertions,
//! and its binary carries the `infraternal-test-only-roster-genesis-v1` marker that the
//! static release gate refuses (`scripts/release/check-production-trust.py`).

#[cfg(not(debug_assertions))]
compile_error!(
    "roster_genesis_fixture is a test-only helper and must never be built without debug assertions"
);

use std::io::{self, BufRead as _, Write as _};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use infraternal_roster::{
    AccountId, DeploymentId, HeadTuple, InstallMode, InstallationId, LocalAdminKey, MachineKind,
    MachineRecord, Role, RoleKey,
    codec::Reader,
    cutover::{GenesisRoles, InventoryEntry, plan_genesis_with_roles, prove_for_cutover},
    object::RawSignature,
};

/// The test-only marker the static release gate refuses. Kept through `black_box` in `main`,
/// so the linker never drops it and a shipped image holding this helper is caught.
static TEST_ONLY_MARKER: &[u8] = b"infraternal-test-only-roster-genesis-v1";

/// The prefix of a stand-in host line.
const WIREGUARD_LINE: &str = "wireguard ";

/// Read the input lines, build and sign the genesis, and print the admission line.
fn main() -> Result<(), String> {
    std::hint::black_box(TEST_ONLY_MARKER);
    let lines: Vec<String> = io::stdin()
        .lock()
        .lines()
        .collect::<Result<_, _>>()
        .map_err(|error| format!("standard input: {error}"))?;
    let mut lines = lines.into_iter();
    let (Some(deployment), Some(owner)) = (lines.next(), lines.next()) else {
        return Err("expected the deployment and owner lines".to_owned());
    };
    let deployment = DeploymentId(decode_array(&deployment, "deployment")?);
    let owner = AccountId(decode_array(&owner, "owner")?);

    let mut given = GenesisRoles::default();
    let mut inventory = Vec::new();
    while let Some(line) = lines.next() {
        if let Some(key) = line.strip_prefix(WIREGUARD_LINE) {
            inventory.push(stand_in(
                &deployment,
                owner,
                decode_array(key, "wireguard key")?,
            )?);
            continue;
        }
        let (Some(proof), Some(roles)) = (lines.next(), lines.next()) else {
            return Err("a host entry needs its record, proof and roles lines".to_owned());
        };
        let entry = real_host(&line, &proof)?;
        let unknown = given.carry_named(
            entry.record.installation_id,
            roles
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty()),
        );
        if !unknown.is_empty() {
            return Err(format!("unknown role names: {}", unknown.join(",")));
        }
        inventory.push(entry);
    }
    if inventory.is_empty() {
        return Err("expected at least one host".to_owned());
    }
    let plan = plan_genesis_with_roles(deployment, inventory, &given);
    if !plan.set_aside.is_empty() || !plan.roles_left_out.is_empty() {
        return Err("a host's record was set aside or a role did not fit".to_owned());
    }

    // Throwaway signers: nothing outside this run ever needs them again.
    let admin = LocalAdminKey::generate(owner).map_err(|_| "admin key")?;
    let keeper = RoleKey::generate().map_err(|_| "keeper key")?;
    let builder = plan
        .builder
        .admin(admin.record())
        .delegation(keeper.delegation(Role::Keeper, 1));
    let pin = builder.pin().map_err(|error| error.to_string())?;
    let genesis = builder
        .sign(&[&admin], &keeper)
        .map_err(|error| error.to_string())?;
    let head = HeadTuple {
        deployment: pin.deployment,
        generation: 0,
        digest: pin.digest,
    };
    writeln!(
        io::stdout().lock(),
        "{} {}",
        STANDARD.encode(head.to_bytes()),
        STANDARD.encode(genesis.to_bytes())
    )
    .map_err(|error| format!("standard output: {error}"))
}

/// The inventory entry of a real host from its record and proof lines.
fn real_host(record: &str, proof: &str) -> Result<InventoryEntry, String> {
    let record = decode(record, "record")?;
    let mut reader = Reader::new(&record);
    let record = MachineRecord::read(&mut reader).map_err(|_| "record does not decode")?;
    reader.finish().map_err(|_| "record has trailing bytes")?;
    let proof = Box::new(decode_array::<{ infraternal_sig::SIGNATURE_BYTES }>(
        proof, "proof",
    )?);
    Ok(InventoryEntry {
        record,
        proof: Some(RawSignature(proof)),
        legacy_fingerprint: None,
    })
}

/// The inventory entry of a stand-in host with `wireguard` as its key: a fresh installation ID
/// and identity key, a system host record, and the record's real possession proof, so the
/// genesis treats it exactly like a host that signed for itself.
fn stand_in(
    deployment: &DeploymentId,
    owner: AccountId,
    wireguard: [u8; 32],
) -> Result<InventoryEntry, String> {
    let secret = infraternal_sig::SecretKey::generate().map_err(|_| "stand-in identity key")?;
    let record = MachineRecord {
        installation_id: InstallationId::random().map_err(|_| "stand-in installation ID")?,
        owner,
        identity_key: infraternal_roster::CompositeKey::from_public(secret.public_key()),
        wireguard_key: Some(wireguard),
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: None,
        mesh_v6: None,
        tags: Vec::new(),
    };
    record
        .check_fields()
        .map_err(|error| format!("stand-in record: {error}"))?;
    let proof =
        prove_for_cutover(deployment, &record, &secret).map_err(|_| "stand-in possession proof")?;
    Ok(InventoryEntry {
        record,
        proof: Some(proof),
        legacy_fingerprint: None,
    })
}

/// Decode one standard-base64 input line named `what`.
fn decode(line: &str, what: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(line.trim())
        .map_err(|_| format!("{what} is not standard base64"))
}

/// Decode one standard-base64 input line named `what` that must be exactly `N` bytes long.
fn decode_array<const N: usize>(line: &str, what: &str) -> Result<[u8; N], String> {
    decode(line, what)?
        .try_into()
        .map_err(|_| format!("{what} is not {N} bytes"))
}
