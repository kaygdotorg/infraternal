//! Words every part of the product uses for an install's scope: a user service or the system service (#795).
//!
//! A Linux machine runs the infraternal agent either as a user service (the account's own systemd manager,
//! `~/.local/share/infraternal`) or as the system service (root, `/var/lib/infraternal`). Some features need
//! root, so a user service reports them as limited and names the one command that moves this machine to the
//! system service. That command's words live here, once: the CLI registers it under these words and every
//! hint prints them, so renaming it is a change to [`MOVE_TO_SYSTEM`] alone.

/// The command, as a person types it, that moves this account's user service to the system service.
pub const MOVE_TO_SYSTEM: &str = "infraternal agent move-to-system";

/// The last word of [`MOVE_TO_SYSTEM`], the subcommand name under `agent`.
#[must_use]
pub fn move_to_system_word() -> &'static str {
    MOVE_TO_SYSTEM.rsplit(' ').next().unwrap_or(MOVE_TO_SYSTEM)
}

/// One plain sentence for a feature a user service cannot run, followed by the way to get it.
///
/// `what` names the feature in a few words and starts a sentence, for example "The mesh".
#[must_use]
pub fn needs_system_service(what: &str) -> String {
    format!(
        "{what} needs the system service. This machine runs infraternal as a user service, which cannot change the network. Run {MOVE_TO_SYSTEM} to move it."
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

    /// The hint names the feature and the exact command.
    #[test]
    fn the_hint_names_the_feature_and_the_command() {
        let hint = needs_system_service("The mesh");
        assert!(hint.starts_with("The mesh needs the system service."));
        assert!(hint.ends_with(&format!("Run {MOVE_TO_SYSTEM} to move it.")));
    }
}
