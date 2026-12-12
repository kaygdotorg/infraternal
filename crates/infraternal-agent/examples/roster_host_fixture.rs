//! Give a stopped infraternal agent a roster before its next start (#801 U5, D491, D-M2).
//! TEST ONLY: it never ships and it never runs against a real deployment.
//!
//! A host with no roster anchor admits no mesh peer, so a proof or harness that starts real
//! infraternal agents and wants them to reach each other must put all of them in one roster
//! first. This helper does the host's two steps of that, offline, on the host's own folders,
//! while its infraternal agent is stopped:
//!
//! - `record`: sign this host's record for a fresh deployment, exactly as the server's own host
//!   does when the server asks for its genesis record;
//! - `admit`: verify the signed genesis against this host's own record and identity key, and
//!   keep its anchor and roster in the host's data folder.
//!
//! Between the two, the infraternal-roster crate's `roster_genesis_fixture` example puts every
//! host's record in one genesis. The infraternal agent's next start loads the kept roster from
//! disk on its normal start path, as any anchored host does, so nothing here needs the agent's
//! inherited server socket or a control call.
//!
//! Usage, with the same three folders and ID the infraternal agent is started with
//! (`--identity-data`, `--installation`, `--mesh-state`):
//!
//! ```text
//! roster_host_fixture record <identity-data> <installation> <mesh-state>
//! roster_host_fixture admit <identity-data> <installation> <mesh-state>
//! ```
//!
//! `record` reads two lines on standard input, the deployment ID (standard base64 of 32 bytes)
//! and the owner account ID (standard base64 of 16 bytes), and writes one line: the record and
//! its possession proof, standard base64, separated by one space. It refuses a host whose mesh
//! folder holds no `WireGuard` key yet (its infraternal agent never ran `mesh.up`): a record
//! without one would let the host into the roster but no peer could ever reach it, and the
//! harness would only fail much later as a missing handshake. `admit` reads the one line
//! `roster_genesis_fixture` writes (head tuple and genesis) and writes nothing. Both exit
//! non-zero, with the reason on standard error, when an input is malformed or the host refuses
//! (a host that already keeps a roster refuses both).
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

/// What to print when the arguments are wrong.
const USAGE: &str =
    "usage: roster_host_fixture record|admit <identity-data> <installation> <mesh-state>";

/// Run one step for the host the arguments name.
#[cfg(target_os = "linux")]
fn main() -> Result<(), String> {
    use std::io::{self, Read as _, Write as _};
    use std::path::{Path, PathBuf};

    use infraternal_agent::{
        browser_peers::{IdentityHome, set_identity_home},
        host_roster,
    };

    std::hint::black_box(TEST_ONLY_MARKER);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [step, data, installation, mesh] = <[String; 4]>::try_from(args).map_err(|_| USAGE)?;
    let installation = uuid::Uuid::parse_str(&installation).map_err(|_| USAGE)?;
    // Both are set before the first roster call, so the holder loads this host's folders.
    if !set_identity_home(IdentityHome {
        data: PathBuf::from(data),
        installation,
    }) || !host_roster::set_mesh_folder(PathBuf::from(&mesh))
    {
        return Err("could not name the host's folders".to_owned());
    }
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| format!("standard input: {error}"))?;
    let mut words = input.split_whitespace();
    let (Some(first), Some(second), None) = (words.next(), words.next(), words.next()) else {
        return Err("expected two values on standard input".to_owned());
    };
    // Every value is base64, so it never needs escaping inside a JSON string; the host decodes
    // and refuses anything else.
    if !first.bytes().chain(second.bytes()).all(is_base64_byte) {
        return Err("an input value is not standard base64".to_owned());
    }
    match step.as_str() {
        "record" => {
            if !has_wireguard_key(Path::new(&mesh))? {
                return Err(
                    "record: the mesh folder has no WireGuard key; start the host once with mesh.up"
                        .to_owned(),
                );
            }
            let request = format!(r#"{{"deployment":"{first}","owner":"{second}"}}"#);
            let reply = host_roster::genesis_proof(request.as_bytes(), None)
                .map_err(|error| format!("record: {error}"))?;
            let reply: serde_json::Value =
                serde_json::from_slice(&reply).map_err(|error| format!("record: {error}"))?;
            let (Some(record), Some(proof)) = (reply["record"].as_str(), reply["proof"].as_str())
            else {
                return Err("record: the host's answer has no record or proof".to_owned());
            };
            writeln!(io::stdout().lock(), "{record} {proof}")
                .map_err(|error| format!("standard output: {error}"))
        }
        "admit" => {
            let request = format!(r#"{{"head":"{first}","genesis":"{second}"}}"#);
            host_roster::genesis_admit(request.as_bytes(), None)
                .map(drop)
                .map_err(|error| format!("admit: {error}"))
        }
        _ => Err(USAGE.to_owned()),
    }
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

/// Whether `byte` belongs to standard base64 (with padding).
#[cfg(target_os = "linux")]
fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

/// Hosts keep a roster only on Linux today (`host_roster` is Linux-only).
#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), String> {
    std::hint::black_box(TEST_ONLY_MARKER);
    Err(format!("{USAGE}: Linux only"))
}
