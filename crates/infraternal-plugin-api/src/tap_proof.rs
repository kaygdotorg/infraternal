//! The memory-only proof that one passkey tap was verified for one fresh action (D333, D425, #835).
//!
//! An action that declares `fresh_passkey` ([`crate::authority::Proof::EachTime`]) runs only after
//! its own passkey tap. [`crate::PluginRegistry`] is the one place that enforces this for plugin
//! actions: its single action lookup refuses such an action unless the call hands over a
//! [`TapProof`] for that exact action id.
//!
//! The proof is built so that bytes can never become one:
//! - it has no `Serialize`/`Deserialize`, no `FromStr`, no `From<&[u8]>` and no `Default`;
//! - its field is private, and its only constructor exists in this crate's own tests, so no
//!   production code anywhere can make one;
//! - its constructor is not `const`, so no `const` item can stand in for a proof that is used
//!   again and again;
//! - it is neither `Clone` nor `Copy`, and the registry takes it by value, so one proof runs one call;
//! - it names one action id, and the registry refuses it for any other action.
//!
//! Every byte-facing entry point of the registry ([`crate::PluginRegistry::call_public`] behind
//! `plugins.sock`, and [`crate::PluginRegistry::call_with_reply`] /
//! [`crate::PluginRegistry::begin_call`] behind the node link) takes no proof at all, so a caller on
//! those paths has nothing to present.
//!
//! Today, then, every fresh plugin action is refused on every path: no route yet carries a tap
//! to the process that runs the plugin. That route is an open owner question (#835). A
//! production constructor added for it must at least:
//! - bind the exact request input the person approved, not only the action id (D336);
//! - expire, so a proof cannot be kept and spent later;
//! - rest on something the host verifies for itself, never on the server's word alone (D491).

use crate::ActionDef;

/// One verified passkey tap, bound to one fresh action and spent by exactly one registry call.
///
/// Only this crate's tests make one, to prove the registry runs a fresh action with its own
/// proof and refuses it with any other. See the module docs for what a production constructor
/// must add before one exists.
///
/// No other crate can make one, so no production code can claim a tap it never verified:
/// ```compile_fail
/// use infraternal_plugin_api::{ActionDef, TapProof};
/// fn forge(action: &ActionDef) -> TapProof {
///     TapProof::after_spending_bound_tap(action)
/// }
/// ```
#[derive(Debug)]
#[must_use = "a tap proof does nothing unless the registry call spends it"]
pub struct TapProof {
    /// The fresh action the tap approved. The registry compares it with the action it resolved.
    action: &'static str,
}

impl TapProof {
    /// Record, in a test, that a passkey tap bound to `action` was just spent.
    ///
    /// Test-only and not `const` on purpose (#835 review): a public constructor would let any
    /// crate claim a tap it never verified, and a `const` item built from it would hand out a
    /// fresh copy at every use, defeating the one-call rule.
    #[cfg(test)]
    pub(crate) fn after_spending_bound_tap(action: &ActionDef) -> Self {
        Self { action: action.id }
    }

    /// Whether this tap approved exactly `action`.
    pub(crate) fn approves(&self, action: &ActionDef) -> bool {
        self.action == action.id
    }
}
