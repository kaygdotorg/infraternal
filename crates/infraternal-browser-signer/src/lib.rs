//! The person's roster signer for the browser tab, as its own WebAssembly module (#801 U5, D449).
//!
//! A deployment's roster starts with a genesis that its first admin signs on their own device, so
//! the tab can make the person's key and sign with it with no other device's help (kayg,
//! 2026-12-12). This crate holds that signer: the seed's composite key and the device side of the
//! genesis ceremony ([`signer`]). The web app loads it through `packages/browser-signer`, only on
//! the page that has just made the owner's account, when the server says a genesis is needed.
//!
//! # Two layouts
//!
//! Whether the signer ships as its own module or inside the browser mesh peer's module is the
//! owner's open packaging call (D-M4). The code is laid out so either is a one-line change:
//!
//! - **Split (this crate).** `scripts/build-browser-signer-wasm` builds this crate's cdylib into
//!   `packages/browser-signer/vendor/`. A tab that only signs never downloads the mesh engine,
//!   and the peer's module carries no signer.
//! - **Merged.** The whole signer is one file, `src/signer.rs`, that names nothing from this
//!   crate. Adding these lines to `crates/infraternal-browser-peer/src/lib.rs` compiles it into
//!   the peer, which already has every dependency it needs (the roster crate with the same
//!   features, the signature crate, `getrandom`, `zeroize` and `wasm-bindgen`):
//!
//!   ```text
//!   /// The person's roster signer and the device side of genesis (#801 U5).
//!   #[path = "../../infraternal-browser-signer/src/signer.rs"]
//!   pub mod signer;
//!   ```
//!
//!   `scripts/build-browser-peer-wasm` then exports `TabSigner` and `TabGenesis` from the
//!   peer's module, and the web app imports them from `packages/browser-peer` instead (one
//!   import in `apps/tracer/src/roster-genesis.on-demand.ts`). Once merged for good, move the
//!   file into the peer and delete this crate.

#![forbid(unsafe_code)]

/// The person's roster signer, held for the session, and the device side of genesis (U5).
pub mod signer;

pub use signer::{ANCHOR_BYTES, RosterSigner, SignedGenesis};

/// The anchor this crate encodes is the browser peer's own, byte for byte.
#[cfg(test)]
mod anchor_tests {
    #![allow(clippy::unwrap_used)]

    use super::{ANCHOR_BYTES, SignedGenesis};
    use infraternal_browser_peer::roster::Anchor;
    use infraternal_roster::{DeploymentId, Digest, GenesisPin};

    /// A signed genesis's anchor decodes with the peer's `Anchor` to the same genesis at
    /// generation zero, and the peer encodes that anchor to the same bytes. If either encoding
    /// changes alone, the tab would keep an anchor its own roster check (and the infraternal
    /// agent) refuses.
    #[test]
    fn the_signer_anchor_is_the_peer_anchor() {
        let pin = GenesisPin {
            deployment: DeploymentId([0x21; 32]),
            digest: Digest([0x43; 64]),
        };
        let signed = SignedGenesis {
            bytes: Vec::new(),
            pin,
            set_aside: 0,
        };
        let bytes = signed.anchor();
        assert_eq!(ANCHOR_BYTES, Anchor::BYTES);
        let decoded = Anchor::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.genesis, pin);
        assert_eq!(decoded.floor, 0);
        assert_eq!(
            Anchor {
                genesis: pin,
                floor: 0
            }
            .to_bytes(),
            bytes
        );
    }
}
