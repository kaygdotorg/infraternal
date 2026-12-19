//! Give a stopped infraternal agent a roster before its next start (#801 U5, D491, D-M2, #1134).
//! TEST ONLY: it never ships and it never runs against a real deployment.
//!
//! A host with no roster anchor admits no mesh peer, so a proof or harness that starts real
//! infraternal agents and wants them to reach each other must put all of them in one roster
//! first. This helper does the host's two steps of that, offline, on the host's own folders,
//! while its infraternal agent is stopped:
//!
//! - `record`: build this host's record for a fresh deployment from what only the host knows
//!   (installation ID, identity key, `WireGuard` key, install mode), with the role tags it is to
//!   hold, and sign the `AddMachine` possession proof for exactly that record with its identity
//!   key, so the proof covers every field the record enters the roster with;
//! - `admit`: verify the signed genesis and every change after it from the generation-zero
//!   anchor, require this host's own record with its own identity key, and keep the anchor and
//!   the roster in the host's data folder.
//!
//! Between the two, the infraternal-roster crate's `roster_genesis_fixture` example signs a
//! genesis that holds no machine and adds every host by one admin-signed change. The
//! infraternal agent's next start loads the kept roster from disk on its normal start path, as
//! any anchored host does, so nothing here needs the agent's inherited server socket or a
//! control call.
//!
//! Usage, with the same three folders and ID the infraternal agent is started with
//! (`--identity-data`, `--installation`, `--mesh-state`):
//!
//! ```text
//! roster_host_fixture record <identity-data> <installation> <mesh-state>
//! roster_host_fixture admit <identity-data> <installation> <mesh-state>
//! ```
//!
//! `record` reads the deployment ID (standard base64 of 32 bytes), the owner account ID
//! (standard base64 of 16 bytes) and, optionally, the role names the record carries,
//! comma-separated (`relay`, `credential-proxy`, ...), each separated by white space; it writes
//! one line: the record and its possession proof, standard base64, separated by one space. It
//! refuses a host whose mesh folder holds no `WireGuard` key yet (its infraternal agent never ran
//! `mesh.up`): a record without one would let the host into the roster but no peer could ever
//! reach it, and the harness would only fail much later as a missing handshake. `admit` reads
//! the one line `roster_genesis_fixture` writes (head tuple, genesis, then every change) and
//! writes nothing. Both exit non-zero, with the reason on standard error, when an input is
//! malformed or the host refuses (a host that already keeps a roster refuses both).
//!
//! It builds only with the `test-only-roster-genesis` feature and only with debug assertions,
//! and its binary carries the `infraternal-test-only-roster-genesis-v1` marker that the static
//! release gate refuses (`scripts/release/check-production-trust.py`).

#[cfg(not(debug_assertions))]
compile_error!(
    "roster_host_fixture is a test-only helper and must never be built without debug assertions"
);

/// The test-only marker the static release gate refuses. Kept through `black_box` in `main`,
/// so the linker never drops it and a shipped image holding this helper is caught.
static TEST_ONLY_MARKER: &[u8] = b"infraternal-test-only-roster-genesis-v1";

#[cfg(target_os = "linux")]
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// What to print when the arguments are wrong.
const USAGE: &str =
    "usage: roster_host_fixture record|admit <identity-data> <installation> <mesh-state>";

/// Run one step for the host the arguments name.
#[cfg(target_os = "linux")]
fn main() -> Result<(), String> {
    use std::io::{self, Read as _};
    use std::path::{Path, PathBuf};

    use infraternal_agent::{
        host_roster,
        node_identity::{IdentityHome, set_identity_home},
    };

    std::hint::black_box(TEST_ONLY_MARKER);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [step, data, installation, mesh] = <[String; 4]>::try_from(args).map_err(|_| USAGE)?;
    let installation = uuid::Uuid::parse_str(&installation).map_err(|_| USAGE)?;
    let home = IdentityHome {
        data: PathBuf::from(data),
        installation,
    };
    // Both are set before the first roster call, so the holder loads this host's folders.
    if !set_identity_home(home.clone()) || !host_roster::set_mesh_folder(PathBuf::from(&mesh)) {
        return Err("could not name the host's folders".to_owned());
    }
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| format!("standard input: {error}"))?;
    let words: Vec<&str> = input.split_whitespace().collect();
    match step.as_str() {
        "record" => {
            let (deployment, owner, roles) = match words.as_slice() {
                [deployment, owner] => (*deployment, *owner, ""),
                [deployment, owner, roles] => (*deployment, *owner, *roles),
                _ => return Err("record: expected the deployment, owner and roles".to_owned()),
            };
            if !has_wireguard_key(Path::new(&mesh))? {
                return Err(
                    "record: the mesh folder has no WireGuard key; start the host once with mesh.up"
                        .to_owned(),
                );
            }
            record(&home, deployment, owner, roles).map_err(|error| format!("record: {error}"))
        }
        "admit" => admit(&words).map_err(|error| format!("admit: {error}")),
        _ => Err(USAGE.to_owned()),
    }
}

/// The `record` step: this host's record for `deployment` and `owner` with the tags of `roles`,
/// and the `AddMachine` possession proof its identity key signs over exactly that record,
/// printed as one line.
#[cfg(target_os = "linux")]
fn record(
    home: &infraternal_agent::node_identity::IdentityHome,
    deployment: &str,
    owner: &str,
    roles: &str,
) -> Result<(), String> {
    use std::io::{self, Write as _};

    use infraternal_agent::host_roster;
    use infraternal_roster::{AccountId, DeploymentId, HostRole, Operation};

    if host_roster::holds_anchor(home).map_err(|error| error.to_string())? {
        return Err("this host already keeps a roster".to_owned());
    }
    let deployment = DeploymentId(decode_array(deployment, "deployment")?);
    let owner = AccountId(decode_array(owner, "owner")?);
    let mut tags = Vec::new();
    for name in roles.split(',').filter(|name| !name.is_empty()) {
        let role = HostRole::ALL
            .into_iter()
            .find(|role| role.name() == name)
            .ok_or_else(|| format!("unknown role name {name}"))?;
        tags.push(role.tag());
    }
    tags.sort_unstable();
    tags.dedup();
    // The offer holds exactly what the host knows about itself; the name is shown only on an
    // approval screen and is in no record.
    let offer =
        host_roster::own_offer(home, "proof-host".to_owned()).map_err(|error| error.to_string())?;
    let record = offer.record(owner, None, None, tags);
    record.check_fields().map_err(|error| error.to_string())?;
    let sign = host_roster::link_signer(home).map_err(|error| error.to_string())?;
    let proof = sign(&deployment, &Operation::AddMachine(record.clone()))
        .map_err(|error| error.to_string())?;
    writeln!(
        io::stdout().lock(),
        "{} {}",
        STANDARD.encode(record.to_bytes()),
        STANDARD.encode(proof.0.as_slice())
    )
    .map_err(|error| format!("standard output: {error}"))
}

/// The `admit` step: the generation-zero head tuple, the genesis and every change after it,
/// verified and kept by this host under the anchor the head names, floor zero.
#[cfg(target_os = "linux")]
fn admit(words: &[&str]) -> Result<(), String> {
    use infraternal_agent::host_roster;
    use infraternal_browser_peer::roster::Anchor;
    use infraternal_roster::{GenesisPin, HeadTuple};

    let [head, genesis, changes @ ..] = words else {
        return Err("expected the head, the genesis and its changes".to_owned());
    };
    let head = HeadTuple::from_bytes(&decode(head, "head")?)
        .ok()
        .filter(|head| head.generation == 0)
        .ok_or("the head is not a generation-zero head tuple")?;
    let genesis = decode(genesis, "genesis")?;
    let changes = changes
        .iter()
        .map(|change| decode(change, "change"))
        .collect::<Result<Vec<_>, _>>()?;
    let changes: Vec<&[u8]> = changes.iter().map(Vec::as_slice).collect();
    let anchor = Anchor {
        genesis: GenesisPin {
            deployment: head.deployment,
            digest: head.digest,
        },
        floor: 0,
    };
    host_roster::admit(&anchor, &genesis, &changes, None)
        .map(drop)
        .map_err(|error| error.to_string())
}

/// Decode one standard-base64 value named `what`.
#[cfg(target_os = "linux")]
fn decode(value: &str, what: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(value)
        .map_err(|_| format!("{what} is not standard base64"))
}

/// Decode one standard-base64 value named `what` that must be exactly `N` bytes long.
#[cfg(target_os = "linux")]
fn decode_array<const N: usize>(value: &str, what: &str) -> Result<[u8; N], String> {
    decode(value, what)?
        .try_into()
        .map_err(|_| format!("{what} is not {N} bytes"))
}

/// Whether the mesh store in `folder` already holds this host's `WireGuard` key. The store's lock
/// is released before returning, so the roster call that follows opens it on its own, the same
/// way the host's genesis record reads it.
#[cfg(target_os = "linux")]
fn has_wireguard_key(folder: &std::path::Path) -> Result<bool, String> {
    let (store, _) = infraternal_plugin_mesh::node_state::Store::open(folder)
        .map_err(|error| format!("record: mesh folder: {error}"))?;
    store
        .public_key()
        .map(|key| key.is_some())
        .map_err(|error| format!("record: mesh key: {error}"))
}

/// Hosts keep a roster only on Linux today (`host_roster` is Linux-only).
#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), String> {
    std::hint::black_box(TEST_ONLY_MARKER);
    Err(format!("{USAGE}: Linux only"))
}
