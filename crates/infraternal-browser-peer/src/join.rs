//! The web page's side of the join link: it checks a device's request and says what it is
//! (contract `contracts/join-link.md` §7, D498, #801). This module answers nothing itself.
//!
//! Who answers. Until 2026-12-13 the web never vouched for a device (web never, kayg 2026-12-11
//! 18:20). D533 (kayg, 2026-12-13) lifts that for **one action only**: the tab may approve a join
//! link with the admin key it holds from setup, until the browser extension can hold an admin key
//! and takes over. That answer is signed in the roster signer module
//! (`crates/infraternal-browser-signer`, `RosterSigner::answer_join`), which checks the offer and
//! the operation again on its own; nothing here makes a tag or signs. Every other roster change
//! stays off the web. The page opens the link so it can show the person what is asking,
//! truthfully:
//!
//! 1. [`JoinApproval::open`]: `tag_machine` over the raw offer, then the strict offer parse, then
//!    the identity key (§7 step 2). Until it succeeds the page shows only "Checking…".
//! 2. [`JoinApproval::operation`]: "Which operation", from the tab's own verified roster, so the
//!    page can say whether the host is new, has new keys, is already in the roster, or can't
//!    join at all.
//!
//! The page parses the link (TypeScript, `apps/tracer/src/join-link.ts`) and hands the secret
//! here as bytes. [`JoinApproval::open`] copies it in, zeroes the caller's array, and wipes its
//! own copy before it returns: this module makes no tag. (The page keeps one copy for the signer
//! until the person approves or leaves, and wipes it then.) Everything else is the shared core in `infraternal_roster::join_link`, so the page checks
//! exactly the bytes the host, the server and the native approvers check.

use infraternal_roster::InstallMode;
use infraternal_roster::join_link::{
    self, HostOffer, JoinOperation, JoinRefusal, JoinSecret, OfferError,
};
use thiserror::Error;
use zeroize::Zeroize as _;

use crate::roster::TabRoster;

/// Why the page could not open a request. Every case means: show what went wrong, nothing else.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum JoinError {
    /// The secret was not 32 bytes.
    #[error("the link's key is not 32 bytes")]
    Secret,
    /// The offer, its tag or its identity key was refused (§5, §6).
    #[error(transparent)]
    Offer(#[from] OfferError),
}

/// One join request the page opened: the offer whose `tag_machine` checked.
pub struct JoinApproval {
    /// The verified offer, with the full identity key.
    offer: HostOffer,
}

impl JoinApproval {
    /// Take the link's secret and check what the server returned for the request (§7 step 2):
    /// `tag_machine` over the raw offer bytes, the strict offer parse, then the identity key.
    ///
    /// `secret` is zeroed before this returns, whether it succeeds or not, and so is the copy
    /// taken here.
    ///
    /// # Errors
    /// [`JoinError::Secret`] for a secret that is not 32 bytes, or [`JoinError::Offer`].
    pub fn open(
        secret: &mut [u8],
        offer: &[u8],
        identity_key: &[u8],
        tag_machine: &[u8],
    ) -> Result<Self, JoinError> {
        let taken = JoinSecret::from_bytes(secret);
        secret.zeroize();
        let secret = taken.map_err(|_| JoinError::Secret)?;
        let opened = HostOffer::open(&secret, offer, identity_key, tag_machine)?;
        Ok(Self { offer: opened })
    }

    /// The verified offer: the name, installation ID, mode and uid the screen shows.
    #[must_use]
    pub fn offer(&self) -> &HostOffer {
        &self.offer
    }

    /// "Which operation" from the tab's own verified roster (§7). The page names it; the answer
    /// is signed in the roster signer module (D533), which picks it again on its own.
    #[must_use]
    pub fn operation(&self, roster: &TabRoster) -> JoinOperation {
        join_link::which_operation(&roster.state(), &self.offer)
    }
}

/// The install mode as the approval screen names it.
#[must_use]
pub fn mode_name(mode: InstallMode) -> &'static str {
    match mode {
        InstallMode::System => "system",
        InstallMode::User => "user",
    }
}

/// The stable string the page maps to its wording for each operation.
#[must_use]
pub fn operation_name(operation: JoinOperation) -> &'static str {
    match operation {
        JoinOperation::Add => "add",
        JoinOperation::Replace => "replace",
        JoinOperation::AnchorOnly => "anchor",
        JoinOperation::Refuse(JoinRefusal::Retired) => "refuse:retired",
        JoinOperation::Refuse(JoinRefusal::KeysInUse) => "refuse:keys-in-use",
        JoinOperation::Refuse(JoinRefusal::RemoveFirst) => "refuse:remove-first",
        JoinOperation::Refuse(JoinRefusal::HostLimit) => "refuse:host-limit",
        JoinOperation::Refuse(JoinRefusal::KeyHistoryFull) => "refuse:key-history-full",
    }
}

/// WebAssembly bindings for [`JoinApproval`]. Errors are strings starting with a kind
/// (`secret:`, `offer:`).
#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::{JoinApproval, JoinError, mode_name, operation_name};
    use crate::roster::wasm::RosterPin;
    use crate::stack_wipe::scrubbed;
    use wasm_bindgen::prelude::*;

    /// Turn a [`JoinError`] into the `kind: detail` string the page classifies.
    fn to_js(error: &JoinError) -> JsValue {
        let kind = match error {
            JoinError::Secret => "secret",
            JoinError::Offer(_) => "offer",
        };
        JsValue::from_str(&format!("{kind}: {error}"))
    }

    /// A join request the tab opened; see [`JoinApproval`]. Call `free()` when the screen
    /// is done with it.
    #[wasm_bindgen]
    pub struct JoinRequest(JoinApproval);

    #[wasm_bindgen]
    impl JoinRequest {
        /// Check the request; see [`JoinApproval::open`]. `secret` is zeroed in place.
        ///
        /// The check runs inside [`scrubbed`], so the copies of the secret it leaves on the stack
        /// (the parsed key, the tag's HMAC state) are wiped before this returns, on every path.
        ///
        /// # Errors
        /// A `kind: detail` string.
        #[wasm_bindgen(constructor)]
        pub fn new(
            secret: &mut [u8],
            offer: &[u8],
            identity_key: &[u8],
            tag_machine: &[u8],
        ) -> Result<Self, JsValue> {
            scrubbed(|| {
                JoinApproval::open(secret, offer, identity_key, tag_machine)
                    .map(Self)
                    .map_err(|e| to_js(&e))
            })
        }

        /// The host's name, as it sent it (ASCII letters, digits, `.`, `_`, `-`).
        #[must_use]
        pub fn name(&self) -> String {
            self.0.offer().name.clone()
        }

        /// The host's 16-byte installation ID.
        #[must_use]
        pub fn installation_id(&self) -> Vec<u8> {
            self.0.offer().installation_id.0.to_vec()
        }

        /// `system` or `user`.
        #[must_use]
        pub fn mode(&self) -> String {
            mode_name(self.0.offer().mode).to_owned()
        }

        /// The uid of a user install, or `undefined`.
        #[must_use]
        pub fn uid(&self) -> Option<u32> {
            self.0.offer().execution_uid
        }

        /// True when the host joins the mesh (it offered a `WireGuard` key).
        #[must_use]
        pub fn in_mesh(&self) -> bool {
            self.0.offer().wireguard_key.is_some()
        }

        /// `add`, `replace`, `anchor` or `refuse:<retired|keys-in-use|remove-first|
        /// host-limit|key-history-full>`, from the tab's verified roster.
        #[must_use]
        pub fn operation(&self, roster: &RosterPin) -> String {
            operation_name(self.0.operation(roster.inner())).to_owned()
        }
    }
}

/// The page's join check on native, with real keys.
#[cfg(test)]
mod tests;
