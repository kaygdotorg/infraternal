//! Words every part of the product uses for an install's scope: a user service or the system service (#795).
//!
//! A Linux host runs the infraternal agent either as a user service (the account's own systemd manager,
//! `~/.local/share/infraternal`) or as the system service (root, `/var/lib/infraternal`). Some features need
//! root, so a user service reports them as limited with one shared sentence.

/// One plain sentence for a feature a user service cannot run, and why.
///
/// `what` names the feature in a few words and starts a sentence, for example "The mesh".
#[must_use]
pub fn needs_system_service(what: &str) -> String {
    format!(
        "{what} needs the system service. This host runs infraternal as a user service, which cannot change the network."
    )
}

/// The shared sentence stays as the CLI and its hints expect (#795).
#[cfg(test)]
mod tests {
    use super::*;

    /// The hint names the feature and the limitation, word for word.
    #[test]
    fn the_hint_names_the_feature_and_the_limitation() {
        assert_eq!(
            needs_system_service("The mesh"),
            "The mesh needs the system service. This host runs infraternal as a user service, which cannot change the network."
        );
    }
}
