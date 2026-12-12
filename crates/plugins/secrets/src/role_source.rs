//! Where a host learns whether it holds the `secrets` role (#830, U5, D491).
//!
//! The only intended source is the U5 role tag (job JU5-ROLES,
//! kayg/infraternal#801; frozen contract `contracts/u5-roles.md`, design
//! `docs/design/u5-role-tags.md`). The `secrets` role is **in force** on a
//! host only while its tag is in the host's record at the roster generation
//! the host verified in its own copy of the admin-signed device list, and the
//! newest role status the host signed for that tag, at that generation or a
//! later one, says `applied`. Secrets membership is exactly the set of hosts
//! where the role is in force. The server's word is never a source (D491):
//! no action, setting or component switch the server sends turns the role on.
//!
//! Until U5 lands there is no signed tag to read, so every host uses
//! [`NoSignedRoles`] and reports the role as off.
//!
//! # How the plugin uses a source
//!
//! [`crate::SecretsAgentPlugin`] holds one source. It asks it when the source
//! is set ([`crate::SecretsAgentPlugin::with_role_source`]) and again each time
//! [`crate::SecretsAgentPlugin::sync_role`] runs, and copies the answer into
//! the store's in-memory gate ([`crate::store::SecretsNodeStore::set_role_enabled`]),
//! which every vault action and stream frame checks. U5's verifier calls
//! `sync_role` after it verifies each new roster generation, so a removed tag
//! stops the host serving at that moment (U5 §6: "stops accepting writes the
//! moment it verifies a generation that removes the tag").
//!
//! A source answers from memory and never blocks: it is read under the role
//! lock and on whatever thread runs the sync.

/// Tells a Secrets host whether it holds the `secrets` role right now.
///
/// Implementations: [`NoSignedRoles`] (always off, the default until U5),
/// the U5 verifier's view of the signed roster (not built yet), and test
/// sources that switch the role on and off.
pub trait RoleSource: Send + Sync {
    /// Whether the `secrets` role is in force on this host now, as
    /// `contracts/u5-roles.md` defines it: the tag is in this host's record at
    /// the verified roster generation and its newest signed role status says
    /// `applied`.
    fn holds_secrets_role(&self) -> bool;
}

/// The role source every host has until U5's signed role tags land: it never
/// grants the role, so no host stores or serves vaults (D491: the server's
/// word is never a source).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSignedRoles;

impl RoleSource for NoSignedRoles {
    /// Always `false`: there is no signed tag to read yet.
    fn holds_secrets_role(&self) -> bool {
        false
    }
}
