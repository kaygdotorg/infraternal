//! Tells whether this server runs as the unprivileged system service (D436, #892).
//!
//! A system install serves from the fixed data folder [`SYSTEM_SERVER_DATA`] as its own
//! account, `infraternal-server`, with no root and no capabilities. Several start-up and
//! control-socket choices differ in that scope:
//! - the embedded infraternal agent keeps its sessions under `<data>/sessions` and never
//!   touches the root runtime folder `/run/infraternal`;
//! - the CA lives under `<data>/ca` instead of a home folder;
//! - locked key memory is required, as it is for a root server;
//! - changing the release channel or rolling back an update is root's job, from the shell.
//!
//! A root server, a per-user server and every test keep their old behaviour, so a dev build
//! and the user scope are unaffected. The data folder is compared as written, exactly like
//! the warm-restart check in the binary crate, so both always agree on the scope.

use std::path::Path;

/// The data folder of the system server once it runs unprivileged (D436).
///
/// It is the `server` child of the shared system base `/var/lib/infraternal`, which root
/// owns. It must stay equal to the binary crate's `install_paths::LINUX_COMBINED_SERVER`.
pub const SYSTEM_SERVER_DATA: &str = "/var/lib/infraternal/server";

/// Whether a process with effective uid `euid` serving `data` is the unprivileged system
/// server: not root, and serving exactly [`SYSTEM_SERVER_DATA`].
#[must_use]
pub fn unprivileged_system(euid: u32, data: &Path) -> bool {
    unprivileged_system_at(euid, data, Path::new(SYSTEM_SERVER_DATA))
}

/// [`unprivileged_system`] with the system data folder passed in, so tests can run the
/// same rule on a temporary folder as an ordinary account.
#[must_use]
pub fn unprivileged_system_at(euid: u32, data: &Path, system_data: &Path) -> bool {
    euid != 0 && data == system_data
}

/// [`unprivileged_system`] for this process: its effective uid serving `data`.
#[must_use]
pub fn this_process(data: &Path) -> bool {
    unprivileged_system(nix::unistd::geteuid().as_raw(), data)
}

#[cfg(test)]
mod tests {
    //! The scope rule on its own, as an ordinary account.
    use super::*;

    /// Only a non-root process on the exact system folder is the unprivileged system server.
    #[test]
    fn only_non_root_on_the_system_folder_is_unprivileged_system() {
        let system = Path::new(SYSTEM_SERVER_DATA);
        assert!(unprivileged_system(991, system));
        assert!(!unprivileged_system(0, system));
        assert!(!unprivileged_system(
            991,
            Path::new("/home/a/.local/state/infraternal")
        ));
        assert!(!unprivileged_system(991, Path::new("/var/lib/infraternal")));
    }
}
