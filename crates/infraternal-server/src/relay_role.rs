//! The relay role of the server's own node, slice 1 (D402 Q3, Q4).
//!
//! The relay is a role of the one binary, not part of the server process: the server's
//! embedded infraternal agent runs it, like any node could. What the server adds is what only
//! it has, the deployment CA. Here it keeps a dedicated **relay leaf** for its public name
//! fresh (`server_leaf`'s relay rotation: 7 days, renewed at half-life while the CA is
//! unlocked, durable in the CA's `active` directory so a locked cold start still has it) and
//! hands it to the mesh coordinator, which sends it to its own node in `mesh.relays`
//! (`infraternal_plugin_mesh::relay_list`). Once the node reports the port it bound, every
//! other node's relay list names this relay.
//!
//! On by default (owner, 2026-12-09, D416): wherever a server serves enrolled hosts, its
//! host runs a relay on UDP 443 (D391), in the infraternal agent process and never in the
//! server process (D436). `--relay-port` moves it and `--no-relay` turns it off; the command line
//! decides the port and calls [`enable`]. A taken port does not stop the server: the node logs
//! why it could not bind, and the coordinator logs which flag fixes it.

use crate::{ca_administration::CaAdministrationConfig, server_leaf};
use infraternal_plugin_mesh::relay_list::{ServeIdentity, ServeSource, set_serve_source};
use openssl::x509::X509;
use std::sync::{Arc, OnceLock, RwLock};

/// The UDP port the relay binds (443 unless `--relay-port`); unset means `--no-relay` or no
/// remote listener.
static PORT: OnceLock<u16> = OnceLock::new();

/// Turn the relay role on, on UDP `port` (chosen by the command line). Call before the server
/// runs.
pub fn enable(port: u16) {
    let _ = PORT.set(port);
}

/// Set once the relay role started, so start-up and first-run activation never both run it.
static SERVE_STARTED: OnceLock<()> = OnceLock::new();

/// Whether this server expects the embedded agent to run the relay.
#[cfg(target_os = "linux")]
pub(crate) fn enabled() -> bool {
    PORT.get().is_some()
}

/// The UDP port the embedded agent's relay serves on, or `None` when the relay is off. The
/// server claims the `relay-udp` socket for `0.0.0.0:<port>` (D436, #892 plan r8).
#[cfg(target_os = "linux")]
pub(crate) fn port() -> Option<u16> {
    PORT.get().copied()
}

/// The relay leaf the node is handed now, as the PEM text the node parses.
struct Current {
    name: String,
    leaf: Option<String>,
    roots: Vec<String>,
}

/// Start the relay leaf rotation and give the coordinator its serve source, when the role
/// was enabled and this server keeps its leaves in a bootstrapped CA directory. Returns the
/// rotation task for the caller to run for the listeners' lifetime.
pub(crate) fn start(
    administration: &CaAdministrationConfig,
    roots: &[X509],
    websocket: bool,
) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
    let (directory, name) = administration.server_leaf()?;
    start_in(
        administration.memory_source(),
        directory,
        name,
        roots,
        websocket,
    )
}

/// [`start`] for a CA that was bootstrapped while the server ran (first run): the remote
/// listeners start only then (`ca_bootstrap::BootstrapRuntime::activate`), and the relay
/// must start with them, or a freshly deployed server would have no relay until its first
/// restart. That server has no HTTPS relay route (it is mounted only at start), so callers
/// pass `websocket = false` and nodes use the UDP relay.
pub(crate) fn start_in(
    source: Arc<crate::ca_memory::MemoryCaSource>,
    directory: std::path::PathBuf,
    name: String,
    roots: &[X509],
    websocket: bool,
) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
    let port = *PORT.get()?;
    if SERVE_STARTED.set(()).is_err() {
        // One relay role per process: the coordinator's serve source is set once.
        return None;
    }
    let retained = server_leaf::load_relay(&directory).unwrap_or_else(|_| {
        tracing::warn!("relay: the retained relay leaf is unreadable; issuing a new one");
        None
    });
    let relay = retained
        .as_ref()
        .map_or_else(uuid::Uuid::new_v4, |(_, relay)| *relay);
    let roots = roots
        .iter()
        .filter_map(|root| root.to_pem().ok())
        .filter_map(|pem| String::from_utf8(pem).ok())
        .collect::<Vec<_>>();
    let current = Arc::new(RwLock::new(Current {
        name: name.clone(),
        leaf: retained
            .as_ref()
            .and_then(|(identity, _)| leaf_pem(identity)),
        roots,
    }));
    let (changes, receiver) = tokio::sync::watch::channel(0_u64);
    set_serve_source(ServeSource {
        websocket,
        identity: {
            let current = current.clone();
            Arc::new(move || {
                let current = current
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Some(ServeIdentity {
                    name: current.name.clone(),
                    leaf: current.leaf.clone()?,
                    roots: current.roots.clone(),
                })
            })
        },
        changes: receiver,
        port,
    });
    let rotation = server_leaf::Rotation {
        source,
        directory,
        name,
        kind: server_leaf::Kind::Relay(relay),
    };
    let first = retained.map(|(identity, _)| identity.certificate);
    Some(server_leaf::run(rotation, first, move |identity| {
        let pem = leaf_pem(identity).ok_or_else(|| std::io::Error::other("relay leaf PEM"))?;
        current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .leaf = Some(pem);
        changes.send_modify(|generation| *generation += 1);
        Ok(())
    }))
}

/// The leaf certificate PEM followed by its PKCS#8 key PEM, the layout the node parses.
fn leaf_pem(identity: &infraternal_agent::remote_tls::Identity) -> Option<String> {
    let bytes = server_leaf::encode(identity).ok()?;
    String::from_utf8(bytes.to_vec()).ok()
}
