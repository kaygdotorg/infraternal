//! A one-host signed genesis for namespace proofs that need a real role (#801, D491, D498).
//!
//! A host serves a role such as `relay` only while the roster it verified tags it with that
//! role and it signed `applied` for it. A proof that starts a real infraternal agent and asks
//! it to serve a role must therefore give that agent a roster first, the same way the server
//! does for its own host: the agent signs its own record (`roster.genesis_proof`), the genesis
//! adds the role tags and is signed by an admin and the keeper, and the agent admits it
//! (`roster.genesis_admit`). This example is the middle step, with throwaway admin and keeper
//! keys that exist only for one run. It never touches a server or a database.
//!
//! Usage: `roster_genesis_fixture` reads five lines on standard input, each one value:
//!
//! 1. the deployment ID, standard base64 of 32 bytes (the one the agent was asked to sign for);
//! 2. the owner account ID, standard base64 of 16 bytes (the same owner the agent was given);
//! 3. the agent's record from `roster.genesis_proof`, standard base64;
//! 4. the agent's possession proof from the same answer, standard base64;
//! 5. the role names to give the host, comma-separated (`relay`, `credential-proxy`, ...), or an
//!    empty line for none.
//!
//! It writes one line: the generation-zero head tuple and the signed genesis, both standard
//! base64, separated by one space, ready for `roster.genesis_admit`. It exits non-zero, with
//! the reason on standard error, when an input is malformed, a role name is unknown, or the
//! record's proof does not verify (the host would be set aside, so there is nothing to admit).

use std::io::{self, BufRead as _, Write as _};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use infraternal_roster::{
    AccountId, DeploymentId, HeadTuple, LocalAdminKey, MachineRecord, Role, RoleKey,
    codec::Reader,
    cutover::{GenesisRoles, InventoryEntry, plan_genesis_with_roles},
    object::RawSignature,
};

/// Read the five input lines, build and sign the genesis, and print the admission line.
fn main() -> Result<(), String> {
    let lines: Vec<String> = io::stdin()
        .lock()
        .lines()
        .take(5)
        .collect::<Result<_, _>>()
        .map_err(|error| format!("standard input: {error}"))?;
    let [deployment, owner, record, proof, roles] =
        <[String; 5]>::try_from(lines).map_err(|_| "expected five input lines".to_owned())?;
    let deployment = DeploymentId(decode_array(&deployment, "deployment")?);
    let owner = AccountId(decode_array(&owner, "owner")?);
    let record = decode(&record, "record")?;
    let mut reader = Reader::new(&record);
    let record = MachineRecord::read(&mut reader).map_err(|_| "record does not decode")?;
    reader.finish().map_err(|_| "record has trailing bytes")?;
    let proof = Box::new(decode_array::<{ infraternal_sig::SIGNATURE_BYTES }>(
        &proof, "proof",
    )?);

    let mut given = GenesisRoles::default();
    let unknown = given.carry_named(
        record.installation_id,
        roles
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty()),
    );
    if !unknown.is_empty() {
        return Err(format!("unknown role names: {}", unknown.join(",")));
    }
    let inventory = vec![InventoryEntry {
        record,
        proof: Some(RawSignature(proof)),
        legacy_fingerprint: None,
    }];
    let plan = plan_genesis_with_roles(deployment, inventory, &given);
    if !plan.set_aside.is_empty() || !plan.roles_left_out.is_empty() {
        return Err("the host's record was set aside or a role did not fit".to_owned());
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
