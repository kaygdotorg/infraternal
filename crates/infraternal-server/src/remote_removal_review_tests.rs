//! Break-it review of the "Copy commands" text a failed host uninstall hands the owner (#235).
//!
//! The person pastes these into a root or account shell on a machine the server
//! can no longer see. They must delete no more than the automatic cleanup would:
//! only an installation whose `.bootstrap-owner` names this host, and only a mesh
//! interface or packet filter carrying our ownership marker.
use super::{Installation, outcome};

const HOST: &str = "0123456789abcdef0123456789abcdef";

/// Extract the checked local command from a completed removal response.
fn manual(mode: &str) -> String {
    outcome(
        "unreachable",
        mode,
        "host.example",
        &[],
        Some(Installation::Mac(HOST)),
        false,
    )
    .1
    .unwrap()
}

/// The server machine joins its own mesh (D239) with the same interface name;
/// another tool may own an `infraternal0` too. An unconditional delete of the
/// name takes that link (and the server's mesh address) down.
#[test]
fn review_manual_rootful_commands_delete_only_marked_kernel_objects() {
    let commands = manual("rootful");
    assert!(
        !commands.contains("ip link delete infraternal0;")
            && !commands.contains("nft delete table inet infraternal_mesh;"),
        "the copied commands delete any interface or table with our name: {commands}"
    );
}

/// `~/.local/share/infraternal` is also the XDG parent of the server's CA
/// (`infraternal/ca`) and a joined node's data (`infraternal/agent`). An
/// unconditional `rm -rf` of the parent wipes those on a shared account.
///
/// Fix (#235): the command is the installed binary's own uninstall, which keeps
/// entries setup did not create; no path is deleted by name.
#[test]
fn review_manual_commands_run_the_installed_uninstall() {
    for (mode, expected) in [
        ("rootful", "infraternal uninstall --agent --system"),
        ("rootless", "infraternal uninstall --agent"),
    ] {
        let commands = manual(mode);
        assert_eq!(
            commands, expected,
            "{mode}: the commands do not run the installed uninstall"
        );
        assert!(!commands.contains("rm "), "{mode}: {commands}");
    }
}

/// An unrecorded installation has no verified command. Local cleanup is conditional.
#[test]
fn no_commands_for_a_host_setup_did_not_install() {
    let (message, manual) = outcome("unreachable", "rootless", "host.example", &[], None, false);
    assert!(manual.is_none());
    assert_eq!(
        message,
        "host.example was removed from the list. If infraternal is still installed, remove it on host.example."
    );
}

/// Session scopes are named per session, not per installation. Stopping every
/// `infraternal-session-*` unit also ends terminals of any other infraternal
/// agent under the same manager (the server's embedded one, a joined node).
#[test]
fn review_manual_commands_stop_only_this_installations_sessions() {
    for mode in ["rootful", "rootless"] {
        let commands = manual(mode);
        assert!(
            !commands.contains("stop 'infraternal-session-*.scope'"),
            "{mode}: stops every infraternal session on the machine: {commands}"
        );
    }
}

/// A kernel object the host's installation did not create is named in the
/// message, so the owner knows it stayed on purpose (#235).
#[test]
fn accepted_uninstall_names_the_objects_it_leaves() {
    let (message, manual) = outcome(
        "requested",
        "rootful",
        "host.example",
        &["infraternal0"],
        Some(Installation::Up),
        false,
    );
    assert_eq!(
        message,
        "host.example was removed. Its infraternal agent is uninstalling itself. Left infraternal0 because infraternal didn't create it here."
    );
    assert!(manual.is_none());
}

/// Offline Macs offer their checked uninstaller even if the PATH link is already gone.
#[test]
fn pending_mac_removal_offers_the_installed_binary() {
    let (message, manual) = outcome(
        "pending",
        "rootful",
        "host.example",
        &[],
        Some(Installation::Mac(HOST)),
        true,
    );
    assert_eq!(
        manual.as_deref(),
        Some("infraternal uninstall --agent --system")
    );
    assert_eq!(
        message,
        "Access revoked for host.example. Already uninstalled infraternal? Choose Forget. If it's still installed, run infraternal uninstall --agent --system on host.example."
    );
}

/// A connected refusal keeps the checked local command for each managed installation.
#[test]
fn refused_managed_removal_offers_the_local_command() {
    for (installation, expected) in [
        (
            Installation::Up,
            "infraternal uninstall --agent --system".to_owned(),
        ),
        (
            Installation::Mac(HOST),
            "infraternal uninstall --agent --system".to_owned(),
        ),
    ] {
        let (message, command) = outcome(
            "refused",
            "rootful",
            "host.example",
            &[],
            Some(installation),
            true,
        );
        assert!(
            message.contains("host replied but could not uninstall"),
            "{message}"
        );
        assert_eq!(command, Some(expected));
    }
}
