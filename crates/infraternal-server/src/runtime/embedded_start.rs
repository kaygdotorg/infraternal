//! How the embedded infraternal agent starts in each install scope (D436, #892).
//!
//! [`embedded_startup`] decides, from the effective uid and the data folder, whether the
//! unprivileged system server's rules apply: sessions in `<data>/sessions`, no Mesh host
//! binding, shells refused as the server's own account, and a private `<data>/mesh` made
//! up front. The helpers here carry out those steps for `build_router_core`, which keeps only
//! the calls. They live apart from `runtime.rs` to keep that file within the repository's
//! per-file size limit; nothing about their behaviour depends on where they sit.

use super::ServerError;
use std::path::{Path, PathBuf};

/// How the embedded infraternal agent starts for this install scope (D436, #892).
///
/// Built by [`embedded_startup`] before the child is spawned. The unprivileged system server
/// has no root runtime folder: `/run/infraternal` belongs to root and `XDG_RUNTIME_DIR` is
/// unset for a system service. So its child keeps sessions in the server's own data folder.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct EmbeddedStartup {
    /// Whether start binds the Mesh identity in `<data>/mesh` to this host first (D392). The
    /// rootful and user servers do; the unprivileged system server does not (J501, unchanged
    /// from when the binding ran inside the legacy state move).
    pub(super) bind_mesh_identity: bool,
    /// The session folder the child gets as `--state`. `None` keeps the child's default
    /// runtime folder, as before D436.
    pub(super) sessions: Option<PathBuf>,
    /// Whether the child refuses logins and shells as its own account, which is the server's
    /// (`--refuse-own-account`, D422, D436, #892). Only the unprivileged system server sets it.
    pub(super) refuse_own_account: bool,
    /// Whether the server creates `<data>/mesh` (0700) before the child starts. Only the
    /// unprivileged system server sets it: no binding step makes the folder there, and without
    /// it the child's mesh restore failed with `NotFound` and logged a misleading line at
    /// every start (#892 VM proof run 8). With the empty folder the child takes the mesh
    /// plugin's "not root and nothing to restore" path: an inactive node, nothing logged.
    pub(super) private_mesh_folder: bool,
}

/// Decide how the embedded infraternal agent starts, for a process with effective uid
/// `euid` serving `data`. `system_data` is the system server's data folder
/// ([`crate::system_scope::SYSTEM_SERVER_DATA`] in production); tests pass a temporary one.
///
/// The unprivileged system server skips the host binding, hands its child
/// `<data>/sessions` and has it refuse shells as the server's own account. Every other scope
/// keeps the binding, the child's default folder and its own-account shells.
#[cfg(any(target_os = "linux", test))]
pub(super) fn embedded_startup(euid: u32, data: &Path, system_data: &Path) -> EmbeddedStartup {
    if crate::system_scope::unprivileged_system_at(euid, data, system_data) {
        EmbeddedStartup {
            bind_mesh_identity: false,
            sessions: Some(data.join("sessions")),
            refuse_own_account: true,
            private_mesh_folder: true,
        }
    } else {
        EmbeddedStartup {
            bind_mesh_identity: true,
            sessions: None,
            refuse_own_account: false,
            private_mesh_folder: false,
        }
    }
}

/// Create the embedded node's mesh folder `mesh_state` as a private (0700) folder of this
/// account, or leave an existing one as it is. The mesh plugin checks the folder's owner and
/// mode itself each time it opens it, so a wrong existing folder is refused there, not here.
///
/// # Errors
/// `InvalidConfiguration` when the folder cannot be created; the start fails closed.
#[cfg(any(target_os = "linux", test))]
pub(super) fn create_private_mesh_folder(mesh_state: &Path) -> Result<(), ServerError> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(mesh_state) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => {
            tracing::error!(
                error_kind = ?error.kind(),
                "embedded Mesh state folder could not be created"
            );
            Err(ServerError::InvalidConfiguration)
        }
    }
}

/// The relay's `relay-udp` socket for the embedded infraternal agent, claimed for
/// `0.0.0.0:<relay port>` (D436, #892 plan r8, r9), with that port, or `None` when the relay
/// is off or the service manager passed no such socket. The server keeps it only to hand
/// duplicates to its children, each with the port it must be bound to (`--relay-port`, #801
/// L1 d); it never binds the relay port in its place.
///
/// # Errors
/// `SocketActivation` when a passed socket is of the wrong type or on the wrong address or
/// port: a broken socket unit fails the start, a missing one does not.
///
/// Without both `remote` and `mesh` there is no relay, so the body can only answer
/// `Ok(None)`. The `Result` stays so the one caller reads the same in every feature set;
/// the lint is expected only in those builds, because with the relay compiled in the
/// `Err` path is real.
#[cfg(target_os = "linux")]
#[cfg_attr(
    not(all(feature = "remote", feature = "mesh")),
    expect(
        clippy::unnecessary_wraps,
        reason = "the relay path that can fail is compiled out; the caller keeps one signature"
    )
)]
pub(super) fn relay_child_socket(
    inherited: &crate::InheritedListeners,
) -> Result<Option<(std::os::fd::OwnedFd, u16)>, ServerError> {
    #[cfg(all(feature = "remote", feature = "mesh"))]
    if let Some(port) = crate::relay_role::port() {
        let expected = std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port));
        return inherited
            .relay(expected)
            .map(|socket| socket.map(|socket| (socket, port)))
            .map_err(ServerError::SocketActivation);
    }
    let _ = inherited;
    Ok(None)
}

/// Bind the embedded node's Mesh identity in `mesh_state` (`<data>/mesh`) to this host before
/// the child starts, refusing an identity copied from another machine (D392, J595 P2-3). See
/// [`crate::embedded_mesh_state::bind_to_host`].
///
/// # Errors
/// `InvalidConfiguration` when the identity is bound to another host, the folder or record is
/// unsafe, the lock is not released in time, or the record cannot be written.
#[cfg(target_os = "linux")]
pub(super) async fn bind_mesh_identity_to_host(mesh_state: PathBuf) -> Result<(), ServerError> {
    let bound =
        tokio::task::spawn_blocking(move || crate::embedded_mesh_state::bind_to_host(&mesh_state))
            .await
            .map_err(|error| {
                tracing::error!(
                    task_panicked = error.is_panic(),
                    "embedded Mesh host binding task failed"
                );
                ServerError::InvalidConfiguration
            })?;
    bound.map_err(|error| {
        tracing::error!(
            error_kind = ?error.kind(),
            "embedded Mesh host binding refused start"
        );
        ServerError::InvalidConfiguration
    })
}
