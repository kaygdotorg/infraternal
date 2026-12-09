//! Words every part of the product uses for an install's scope: a user service or the system service (#795).
//!
//! A Linux host runs the infraternal agent either as a user service (the account's own systemd manager,
//! `~/.local/share/infraternal`) or as the system service (root, `/var/lib/infraternal`). Some features need
//! root, so a user service reports them as limited and names the one command that moves this host to the
//! system service. That command's words live here, once: the CLI registers it under these words and every
//! hint prints them, so renaming it is a change to [`MOVE_TO_SYSTEM`] alone.

/// The command, as a person types it, that moves this account's user service to the system service.
pub const MOVE_TO_SYSTEM: &str = "infraternal agent move-to-system";

/// The last word of [`MOVE_TO_SYSTEM`], the subcommand name under `agent`.
#[must_use]
pub fn move_to_system_word() -> &'static str {
    MOVE_TO_SYSTEM.rsplit(' ').next().unwrap_or(MOVE_TO_SYSTEM)
}

/// The command that prints [`NIXOS_MODULE`], as a person types it.
pub const NIXOS_MODULE_COMMAND: &str = "infraternal agent nixos-module";

/// The last word of [`NIXOS_MODULE_COMMAND`], the subcommand name under `agent`.
#[must_use]
pub fn nixos_module_word() -> &'static str {
    NIXOS_MODULE_COMMAND
        .rsplit(' ')
        .next()
        .unwrap_or(NIXOS_MODULE_COMMAND)
}

/// The NixOS module that runs the infraternal agent as the system service (#795).
///
/// NixOS builds `/etc/systemd/system` from the person's configuration, so nothing may write a
/// unit there. On NixOS the system service is therefore declared by this module, which the
/// person imports once. The move to the system service then only fills `/var/lib/infraternal`
/// and starts the module's unit. The file explains itself to the person who reads it.
pub const NIXOS_MODULE: &str = include_str!("nixos_module.nix");

/// The first line of every unit [`NIXOS_MODULE`] declares. The installer reads it to tell the
/// module's unit from one it does not own.
pub const NIXOS_MODULE_MARKER: &str = "# infraternal nixos module";

/// The one line the person adds to their NixOS configuration, next to the saved module.
pub const NIXOS_MODULE_IMPORT: &str = "imports = [ ./infraternal-agent.nix ];";

/// One plain sentence for a feature a user service cannot run, followed by the way to get it.
///
/// `what` names the feature in a few words and starts a sentence, for example "The mesh".
#[must_use]
pub fn needs_system_service(what: &str) -> String {
    format!(
        "{what} needs the system service. This host runs infraternal as a user service, which cannot change the network. Run {MOVE_TO_SYSTEM} to move it."
    )
}

/// The command words and the move checks stay as the CLI and its hints expect (#795).
#[cfg(test)]
mod tests {
    use super::*;

    /// The subcommand word is the command's last word, so the CLI and the hints cannot drift apart.
    #[test]
    fn the_subcommand_word_is_the_last_word_of_the_command() {
        assert_eq!(move_to_system_word(), "move-to-system");
        assert!(MOVE_TO_SYSTEM.starts_with("infraternal agent "));
    }

    /// The module declares both units under the marker the installer looks for, runs the
    /// agent's own binary (never a store path), and gives it NixOS's tools on PATH.
    #[test]
    fn the_nixos_module_declares_both_units_with_the_marker() {
        assert_eq!(nixos_module_word(), "nixos-module");
        assert!(NIXOS_MODULE_COMMAND.starts_with("infraternal agent "));
        for unit in [
            "infraternal-agent.service",
            "infraternal-agent-undo.service",
        ] {
            assert!(NIXOS_MODULE.contains(&format!("systemd.units.\"{unit}\"")));
        }
        assert_eq!(NIXOS_MODULE.matches(NIXOS_MODULE_MARKER).count(), 2);
        assert!(NIXOS_MODULE.contains("ExecStart=\"/var/lib/infraternal/bin/current\" agent"));
        assert!(
            NIXOS_MODULE
                .lines()
                .filter(|line| line.trim_start().starts_with("Exec"))
                .all(|line| !line.contains("/nix/store"))
        );
        assert!(
            NIXOS_MODULE.contains(
                "Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin"
            )
        );
        assert!(NIXOS_MODULE.contains(NIXOS_MODULE_IMPORT));
    }

    /// The hint names the feature and the exact command.
    #[test]
    fn the_hint_names_the_feature_and_the_command() {
        let hint = needs_system_service("The mesh");
        assert!(hint.starts_with("The mesh needs the system service."));
        assert!(hint.ends_with(&format!("Run {MOVE_TO_SYSTEM} to move it.")));
    }
}
