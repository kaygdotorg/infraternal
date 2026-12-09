//! The memory-only proof that one passkey tap was verified for one fresh action (D333, D425, #835).
//!
//! An action that declares `fresh_passkey` ([`crate::authority::Proof::EachTime`]) runs only after
//! its own passkey tap. [`crate::PluginRegistry`] is the one place that enforces this for plugin
//! actions: its single action lookup refuses such an action unless the call hands over a
//! [`TapProof`] for that exact action id.
//!
//! The proof is built so that bytes can never become one:
//! - it has no `Serialize`/`Deserialize`, no `FromStr`, no `From<&[u8]>` and no `Default`;
//! - its field is private, so it can only be made through [`TapProof::after_spending_bound_tap`];
//! - it is neither `Clone` nor `Copy`, and the registry takes it by value, so one tap runs one call;
//! - it names one action id, and the registry refuses it for any other action.
//!
//! Every byte-facing entry point of the registry ([`crate::PluginRegistry::call_public`] behind
//! `plugins.sock`, and [`crate::PluginRegistry::call_with_reply`] /
//! [`crate::PluginRegistry::begin_call`] behind the node link) takes no proof at all, so a caller on
//! those paths has nothing to present. Only code running in the same process right after a
//! server-verified tap may make one.

use crate::ActionDef;

/// One verified passkey tap, bound to one fresh action and spent by exactly one registry call.
///
/// Make it only in the process that just spent the tap bound to this action (for the server, its
/// `action_tap::require_tap_tx` ceremony), and hand it straight to
/// [`crate::PluginRegistry::call_with_tap`]. Never build one from anything a peer sent.
#[derive(Debug)]
#[must_use = "a tap proof does nothing unless the registry call spends it"]
pub struct TapProof {
    /// The fresh action the tap approved. The registry compares it with the action it resolved.
    action: &'static str,
}

impl TapProof {
    /// Record that the caller has just spent a passkey tap bound to `action`.
    ///
    /// The name is long on purpose: a call site reads as the claim it makes. The caller is
    /// responsible for that claim being true; this type only guarantees that the claim cannot
    /// arrive as bytes and cannot be reused or redirected to another action.
    pub const fn after_spending_bound_tap(action: &ActionDef) -> Self {
        Self { action: action.id }
    }

    /// Whether this tap approved exactly `action`.
    pub(crate) fn approves(&self, action: &ActionDef) -> bool {
        self.action == action.id
    }
}
