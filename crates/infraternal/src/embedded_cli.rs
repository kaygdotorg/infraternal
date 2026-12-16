//! Keeps trusted inherited-fd startup off the server/enrollment parser working set, sharing existing Clap flag validation [9][41], #78.

use clap::{Args, Parser};
use std::{ffi::OsString, path::PathBuf, process::ExitCode};

/// The same boot flags are flattened into both the public and inherited-fd parsers.
#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Trusted socketpair inherited from the spawning server.
    #[arg(long)]
    pub(crate) fd: Option<i32>,
    /// Override the private runtime state directory.
    #[arg(long)]
    pub(crate) state: Option<PathBuf>,
    /// Override only the embedded node's private mesh state directory.
    #[arg(long, hide = true)]
    pub(crate) mesh_state: Option<PathBuf>,
    /// The coordinator hostname from the parent server configuration.
    #[arg(long, hide = true, requires = "fd")]
    pub(crate) mesh_server_host: Option<String>,
    /// The server host's identity folder: where its node identity key lives (U5, #801, D436).
    #[arg(long, hide = true, requires_all = ["fd", "installation"])]
    pub(crate) identity_data: Option<PathBuf>,
    /// The server host's installation ID, kept by the server beside that folder.
    #[arg(long, hide = true, requires = "identity_data")]
    pub(crate) installation: Option<uuid::Uuid>,
    /// The relay's UDP socket the server handed this child (D436, #892 plan r8). The mesh
    /// node runs its relay role on it instead of binding the relay's port itself.
    #[arg(long, hide = true, requires_all = ["fd", "relay_port"])]
    pub(crate) relay_fd: Option<i32>,
    /// The relay port the server is configured with. The socket from `--relay-fd` is kept
    /// only when it is bound to this port on every address (#801 L1 d).
    #[arg(long, hide = true, requires = "relay_fd")]
    pub(crate) relay_port: Option<u16>,
    /// Refuse logins and shells as this process's own account. The unprivileged system
    /// server passes it, because its child runs as the server's account (D422, D436, #892).
    #[arg(long, hide = true, requires = "fd")]
    pub(crate) refuse_own_account: bool,
    /// Host the relay role only and never run a mesh node. The server passes it on every spawn
    /// of its embedded child, whose computer's mesh node is its own installed infraternal agent
    /// (#1116); the mesh proofs, which run the devices they simulate this way too, do not.
    #[arg(long, hide = true, requires = "fd")]
    pub(crate) relay_only: bool,
}

/// The reduced command line of the trusted inherited-fd child, including its private Mesh path.
/// It keeps this start-up path small instead of building the whole public command tree.
#[derive(Parser)]
#[command(name = "infraternal agent")]
struct Inherited {
    #[command(flatten)]
    options: Options,
}

/// True when `args` (program name first) is the internal inherited-fd start-up:
/// the `agent` command with `--fd`, and none of `--help`, `-h`, `--version` or
/// `--data`, which belong to the full public parser.
fn requested(args: &[OsString]) -> bool {
    args.get(1).is_some_and(|arg| arg == "agent")
        && args.iter().skip(2).any(|arg| {
            arg == "--fd" || arg.as_encoded_bytes().starts_with(b"--fd=")
        })
        // Preserve the complete public help and operator modes. Only the
        // internal fd/state invocation takes the small parser path.
        && !args.iter().skip(2).any(|arg| {
            matches!(arg.to_str(), Some("--help" | "-h" | "--version" | "--data"))
                || arg.as_encoded_bytes().starts_with(b"--data=")
        })
}

/// Parse trusted embedded startup without constructing unrelated command trees.
/// Unknown options/actions still fail through the existing Clap engine; no
/// alternative parser or new descriptor ownership rule is introduced.
///
/// Returns `None` when this process was not started that way, so the caller continues with
/// the normal command line. Otherwise it runs the infraternal agent on the inherited
/// socketpair and returns the exit code: success when the agent stops cleanly, failure
/// (with a message on standard error) when it errors, and `2` for unparsable arguments or a
/// missing `--fd`.
pub(crate) fn run_if_requested() -> Option<ExitCode> {
    let args: Vec<_> = std::env::args_os().collect();
    if !requested(&args) {
        return None;
    }
    let program = args.first()?.clone();
    let parsed =
        Inherited::try_parse_from(std::iter::once(program).chain(args.into_iter().skip(2)));
    let Ok(Inherited { options }) = parsed else {
        eprintln!("invalid infraternal agent startup arguments");
        return Some(ExitCode::from(2));
    };
    let Some(fd) = options.fd else {
        return Some(ExitCode::from(2));
    };
    // The child restores mesh DNS before handling a request from the parent.
    if let Some(host) = options.mesh_server_host.as_deref() {
        #[cfg(feature = "remote")]
        infraternal_plugin_api::name_lookup::set_bypass_hosts([host]);
        #[cfg(all(feature = "plugin-mesh", any(target_os = "linux", target_os = "macos")))]
        infraternal_plugin_mesh::node_actions::set_protected_dns_server_hosts([host]);
        let _ = host;
    }
    // The server host is a roster host like any other (U5, #801, D436): its identity key lives
    // in the folder the server named, bound to the server host's installation ID, and its
    // genesis record names the WireGuard key of the mesh folder this child runs.
    #[cfg(all(feature = "remote", target_os = "linux"))]
    if let (Some(data), Some(installation)) = (options.identity_data.clone(), options.installation)
    {
        let home = infraternal_agent::node_identity::IdentityHome { data, installation };
        if !infraternal_agent::node_identity::set_identity_home(home) {
            eprintln!("infraternal agent identity folder conflicts with an earlier one");
            return Some(ExitCode::FAILURE);
        }
        infraternal_agent::host_roles::install_roster_roles();
        if let Some(mesh) = options.mesh_state.clone()
            && !infraternal_agent::host_roster::set_mesh_folder(mesh)
        {
            eprintln!("infraternal agent mesh folder conflicts with an earlier one");
            return Some(ExitCode::FAILURE);
        }
    }
    if options.refuse_own_account {
        infraternal_agent::logins::refuse_own_account();
    }
    if options.relay_only {
        infraternal_agent::plugins::set_relay_only();
    }
    // The relay socket is optional: a refused one leaves the relay off, never the agent.
    if let (Some(relay_fd), Some(relay_port)) = (options.relay_fd, options.relay_port) {
        #[cfg(all(feature = "plugin-mesh", any(target_os = "linux", target_os = "macos")))]
        if let Err(error) = infraternal_agent::adopt_relay_socket(relay_fd, relay_port) {
            eprintln!("infraternal agent: the relay socket from the server was refused: {error}");
        }
        let _ = (relay_fd, relay_port);
    }
    // The namespace matrix takes this inherited-fd path instead of the public parser.
    #[cfg(all(feature = "mesh-transport-proof", target_os = "linux"))]
    crate::remote::enable_fixture_relay_websocket();
    Some(
        match infraternal_agent::run_embedded_with_mesh_state(fd, options.state, options.mesh_state)
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("infraternal agent failed: {error}");
                ExitCode::FAILURE
            }
        },
    )
}

#[cfg(test)]
#[path = "embedded_cli_tests.rs"]
mod tests;
