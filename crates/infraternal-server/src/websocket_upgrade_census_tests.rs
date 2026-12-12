//! Every place the server accepts a WebSocket or another upgraded connection, checked
//! against a reviewed list (#893, D422 as amended on 2026-12-11, D491).
//!
//! The server ends and relays no terminal or screen stream. A new upgraded route could
//! bring such a relay back without anyone noticing, so this test fails as soon as one
//! appears, until someone has checked that it carries no terminal or screen content and
//! has added it below.
//!
//! An axum router cannot list its routes once built, so the test reads the server's own
//! source instead: it counts, per file, the handlers that take a `WebSocketUpgrade` and
//! the places that take hyper's `OnUpgrade` out of a request. Test files are skipped.

use std::collections::BTreeMap;
use std::path::Path;

/// The reviewed upgrade sites: source file (relative to `src/`), how many sites it has,
/// and the routes they serve. The routes are exactly the plan's allowlist.
const REVIEWED: &[(&str, usize, &str)] = &[
    (
        "bootstrap_api.rs",
        2,
        "/v1/bootstrap/ws: the authenticating handler and its admitted half",
    ),
    (
        "bootstrap_direct_api.rs",
        1,
        "infraternal_plugin_ssh::direct_setup::PATH",
    ),
    ("bootstrap_setup_api.rs", 1, "/v1/bootstrap/setup/ws"),
    (
        "browser_mesh.rs",
        2,
        "/v1/mesh/browser-relay: the tab's and the extension's entrance (ciphertext only)",
    ),
    (
        "relay_http.rs",
        1,
        "infraternal_plugin_mesh::relay_list::STREAM_PATH",
    ),
    (
        "remote_agent_http.rs",
        1,
        "/remote/agent and /remote/device: one carrier for both",
    ),
    (
        "websocket.rs",
        1,
        "/v1/ws: actions and events; every terminal or screen request is refused with 4409",
    ),
];

/// Whether `name`, a file stem or folder name, belongs to tests rather than the server.
fn is_test_name(name: &str) -> bool {
    name.ends_with("tests") || name.ends_with("_test") || name == "test_support"
}

/// Count the upgrade sites of every non-test Rust file under `directory` into `sites`,
/// keyed by the path relative to `root`.
fn upgrade_sites(directory: &Path, root: &Path, sites: &mut BTreeMap<String, usize>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        if is_test_name(&stem) {
            continue;
        }
        if path.is_dir() {
            upgrade_sites(&path, root, sites);
            continue;
        }
        if path.extension().is_none_or(|extension| extension != "rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        let count = source
            .lines()
            .filter(|line| {
                line.contains(": WebSocketUpgrade") || line.contains("upgrade::OnUpgrade>")
            })
            .count();
        if count > 0 {
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            sites.insert(relative, count);
        }
    }
}

/// The server accepts upgraded connections only on the reviewed routes.
#[test]
fn only_reviewed_routes_accept_an_upgraded_connection() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeMap::new();
    upgrade_sites(&root, &root, &mut found);
    let reviewed: BTreeMap<String, usize> = REVIEWED
        .iter()
        .map(|(file, count, _routes)| ((*file).to_owned(), *count))
        .collect();
    assert_eq!(
        found, reviewed,
        "the server's upgraded routes changed. Check that the new one carries no terminal or \
         screen content (#893, D422), then add it to REVIEWED"
    );
}
