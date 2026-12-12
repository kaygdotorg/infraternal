//! The roster signer's anchor is the browser peer's own, byte for byte (#801 U5, review P3).
//!
//! The tab keeps the anchor of the genesis it signs (`signer::SignedGenesis::anchor`) and later
//! checks every roster from it with the peer's `roster::Anchor`; the infraternal agent keeps the
//! same form on disk. If either encoding changed alone, the tab would keep an anchor its own
//! roster check refuses.
//!
//! The signer is one file, `crates/infraternal-browser-signer/src/signer.rs`, that compiles alone
//! (its own WebAssembly module, the split layout) or inside the peer (merged, D-M4). This test
//! compiles that file into itself from the same path, so it runs, unchanged, in either layout and
//! needs no dependency on the signer crate. The file's own tests run here too.

#![allow(clippy::unwrap_used)]

/// The tab's roster signer, compiled from its one source file.
#[path = "../../infraternal-browser-signer/src/signer.rs"]
mod signer;

use infraternal_browser_peer::roster::Anchor;
use infraternal_roster::{DeploymentId, Digest, GenesisPin};
use signer::{ANCHOR_BYTES, SignedGenesis};

/// A signed genesis's anchor decodes with the peer's `Anchor` to the same genesis at generation
/// zero, and the peer encodes that anchor to the same bytes.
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
