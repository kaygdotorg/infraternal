//! A signed roster for proofs and harnesses that need real hosts in one roster (#801, D491,
//! D498, #1134). TEST ONLY: it never ships and it never runs against a real deployment.
//!
//! A host admits a mesh peer only when the roster it verified lists that peer, and it serves a
//! role such as `relay` only while that roster tags it with the role. A proof that starts real
//! infraternal agents must therefore give each of them one shared roster first. Each agent
//! signs its own record, with the role tags it is to hold, for a fresh deployment
//! (`roster_host_fixture record`, in the infraternal-agent crate). This example signs a genesis
//! that holds only throwaway admin and keeper keys, which exist for one run only, and then adds
//! each host by one admin-signed `AddMachine` change, the way every host enters a roster: the
//! host's own possession proof covers its whole record, tags included. Each agent then keeps
//! that roster (`roster_host_fixture admit`), verifying the genesis and every change, and its
//! next normal start loads it. It never touches a server or a database.
//!
//! Usage: `roster_genesis_fixture` reads lines on standard input until its end:
//!
//! 1. the deployment ID, standard base64 of 32 bytes (the one the agents signed for);
//! 2. the owner account ID, standard base64 of 16 bytes (the same owner the agents were given);
//!
//! then one entry per host, in any mix of these two forms:
//!
//! - a real host as three lines: its record and its possession proof (both standard base64,
//!   as `roster_host_fixture record` prints them) and the role names its record must carry,
//!   comma-separated (`relay`, `credential-proxy`, ...), or an empty line for none;
//! - a stand-in host as one line `wireguard <key>`, where `<key>` is the standard base64 of a
//!   32-byte `WireGuard` public key. This example makes a throwaway identity key and record for
//!   it, so a scale harness can list many peers that are not real processes.
//!
//! Hosts are added in input order, one change each, generation 1 first.
//!
//! It writes one line of standard-base64 values separated by single spaces: the generation-zero
//! head tuple (the anchor), the signed genesis, then every change in order, ready for
//! `roster_host_fixture admit`. It exits non-zero, with the reason on standard error, when an
//! input is malformed, a role name is unknown, a record's tags are not exactly the named roles,
//! or the roster refuses a host (a proof that does not cover the record, or a key or address
//! already in use), so the roster is never other than the one the proof asked for.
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
    AccountId, DeploymentId, HeadTuple, HostRole, InstallMode, InstallationId, LocalAdminKey,
    MachineKind, MachineRecord, Operation, RoleKey, TagId, codec::Reader, object::RawSignature,
    prove_possession, test_support::genesis_then_proven_machines,
};

/// The test-only marker the static release gate refuses. Kept through `black_box` in `main`,
/// so the linker never drops it and a shipped image holding this helper is caught.
static TEST_ONLY_MARKER: &[u8] = b"infraternal-test-only-roster-genesis-v1";

/// The prefix of a stand-in host line.
const WIREGUARD_LINE: &str = "wireguard ";

/// Read the input lines, build and sign the roster, and print the admission line.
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

    let mut hosts = Vec::new();
    while let Some(line) = lines.next() {
        if let Some(key) = line.strip_prefix(WIREGUARD_LINE) {
            hosts.push(stand_in(
                &deployment,
                owner,
                decode_array(key, "wireguard key")?,
            )?);
            continue;
        }
        let (Some(proof), Some(roles)) = (lines.next(), lines.next()) else {
            return Err("a host entry needs its record, proof and roles lines".to_owned());
        };
        hosts.push(real_host(&line, &proof, &roles)?);
    }
    if hosts.is_empty() {
        return Err("expected at least one host".to_owned());
    }

    // Throwaway signers: nothing outside this run ever needs them again.
    let admin = LocalAdminKey::generate(owner).map_err(|_| "admin key")?;
    let keeper = RoleKey::generate().map_err(|_| "keeper key")?;
    let chain = genesis_then_proven_machines(deployment, &admin, &keeper, hosts)
        .map_err(|error| format!("a host was refused: {error}"))?;
    let head = HeadTuple {
        deployment: chain.pin.deployment,
        generation: 0,
        digest: chain.pin.digest,
    };
    let mut line = format!(
        "{} {}",
        STANDARD.encode(head.to_bytes()),
        STANDARD.encode(&chain.genesis)
    );
    for change in &chain.changes {
        line.push(' ');
        line.push_str(&STANDARD.encode(change));
    }
    writeln!(io::stdout().lock(), "{line}").map_err(|error| format!("standard output: {error}"))
}

/// A real host's record and possession proof from its three lines. The record's tags must be
/// exactly the roles named on the third line: the host signed its record with them, and the
/// proof covers them, so a mismatch means the harness and the host disagree.
fn real_host(
    record: &str,
    proof: &str,
    roles: &str,
) -> Result<(MachineRecord, RawSignature), String> {
    let record = decode(record, "record")?;
    let mut reader = Reader::new(&record);
    let record = MachineRecord::read(&mut reader).map_err(|_| "record does not decode")?;
    reader.finish().map_err(|_| "record has trailing bytes")?;
    let proof = Box::new(decode_array::<{ infraternal_sig::SIGNATURE_BYTES }>(
        proof, "proof",
    )?);
    if record.tags != role_tags(roles)? {
        return Err("a host's record does not carry exactly its named roles".to_owned());
    }
    Ok((record, RawSignature(proof)))
}

/// The ascending role tags for a comma-separated list of role names; an empty list gives none.
fn role_tags(roles: &str) -> Result<Vec<TagId>, String> {
    let mut tags = Vec::new();
    let mut unknown = Vec::new();
    for name in roles
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        if let Some(role) = HostRole::ALL.into_iter().find(|role| role.name() == name) {
            tags.push(role.tag());
        } else {
            unknown.push(name);
        }
    }
    if !unknown.is_empty() {
        return Err(format!("unknown role names: {}", unknown.join(",")));
    }
    tags.sort_unstable();
    tags.dedup();
    Ok(tags)
}

/// A stand-in host with `wireguard` as its key: a fresh installation ID and identity key, an
/// untagged system host record, and that record's real `AddMachine` possession proof, so the
/// roster treats it exactly like a host that signed for itself.
fn stand_in(
    deployment: &DeploymentId,
    owner: AccountId,
    wireguard: [u8; 32],
) -> Result<(MachineRecord, RawSignature), String> {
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
    let proof = prove_possession(deployment, &Operation::AddMachine(record.clone()), &secret)
        .map_err(|error| format!("stand-in possession proof: {error}"))?;
    Ok((record, proof))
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
