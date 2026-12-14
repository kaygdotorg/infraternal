//! The tab's roster pin: which node identity keys a browser may trust (D449, D491, #580).
//!
//! The browser mesh handshake checks the node's proof against one composite identity key. That
//! key must come from a source the server cannot forge. This module is that source. It verifies
//! the passkey-signed machine roster from an [`Anchor`] the server never gets to choose, and then
//! answers "which key does host X hold?" from the verified roster only.
//!
//! # Where the anchor comes from
//!
//! The anchor is the deployment ID, the genesis digest and the highest generation this account
//! has seen. A browser gets it in one of three ways, and never from a plain server answer:
//! - its own saved copy (IndexedDB, written only after a verification succeeded);
//! - the account's sealed copy, which the server stores but cannot read or forge: the tab seals
//!   it with a key derived from the account key that only a passkey sign-in unlocks (owner,
//!   2026-12-09, JPIN A);
//! - a pin code shown by a device that already trusts the roster (for a browser whose passkey
//!   cannot unlock the account key).
//!
//! # Rollback
//!
//! The floor is the highest of the anchor's generation and the saved copy's generation. A roster
//! below the floor is refused ([`PinError::Rollback`]), and a change that does not extend the
//! saved head is refused as tampering. So a server can withhold newer generations (the accepted
//! D449 cost), but it cannot hand back an older one to a browser that has seen newer.
//!
//! A floor alone does not name a head. When a rules change makes the saved copy unreadable
//! (its checkpoint digest is versioned), the browser keeps that copy's head as a [`SeenHead`]
//! and replays from genesis with [`TabRoster::open_reaching`]: the replay must pass through
//! exactly that head, so a keeper cannot hand back another history of the same length that
//! leaves out a change this browser already verified, such as a removal (#951).
//!
//! # Cost
//!
//! Verifying runs once per new generation: genesis and each change carry composite signatures.
//! After that, [`TabRoster::node_identity`] is one hash-map lookup with no signature check.

use infraternal_roster::{
    DeploymentId, Digest, GenesisPin, InstallationId, Offer, Pin, RosterError, Verifier,
};
use thiserror::Error;

/// Format marker at the start of an encoded [`Anchor`] ("infraternal roster pin, version 1").
const ANCHOR_MARKER: [u8; 4] = *b"IRP1";

/// The trust a browser starts from: which roster it accepts and how far it has seen.
///
/// It holds no secret. It must reach the tab over a path the server cannot forge (see the
/// module docs); the server may only carry it sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    /// The deployment and genesis digest this account trusts.
    pub genesis: GenesisPin,
    /// The highest roster generation this account has verified. Older rosters are refused.
    pub floor: u64,
}

impl Anchor {
    /// Encoded size: marker, deployment ID, genesis digest and floor.
    pub const BYTES: usize = 4 + 32 + 64 + 8;

    /// Encode as `marker | deployment | genesis digest | floor (big endian)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTES);
        out.extend_from_slice(&ANCHOR_MARKER);
        out.extend_from_slice(&self.genesis.deployment.0);
        out.extend_from_slice(&self.genesis.digest.0);
        out.extend_from_slice(&self.floor.to_be_bytes());
        out
    }

    /// Decode exactly [`Anchor::BYTES`] bytes.
    ///
    /// # Errors
    /// [`PinError::Malformed`] for a wrong length or marker.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PinError> {
        if bytes.len() != Self::BYTES || bytes[..4] != ANCHOR_MARKER {
            return Err(PinError::Malformed);
        }
        let mut deployment = [0; 32];
        deployment.copy_from_slice(&bytes[4..36]);
        let mut digest = [0; 64];
        digest.copy_from_slice(&bytes[36..100]);
        let mut floor = [0; 8];
        floor.copy_from_slice(&bytes[100..108]);
        Ok(Self {
            genesis: GenesisPin {
                deployment: DeploymentId(deployment),
                digest: Digest(digest),
            },
            floor: u64::from_be_bytes(floor),
        })
    }
}

/// Why the tab refused a roster. Each case means the mesh path must not start.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PinError {
    /// The anchor or saved pin bytes are not in the expected format.
    #[error("roster pin is malformed")]
    Malformed,
    /// There is no saved copy and the server sent no genesis, so nothing can be verified.
    #[error("no roster to verify")]
    Missing,
    /// A signature, digest, parent or deployment check failed: the server sent bytes the
    /// administrators did not sign, or a branch that does not extend what this browser saw.
    #[error("roster refused: {0}")]
    Tampered(RosterError),
    /// The verified roster is older than one this account has already seen.
    #[error("roster generation {got} is older than {floor}")]
    Rollback {
        /// The highest generation this account has seen.
        floor: u64,
        /// The generation the server's roster reaches.
        got: u64,
    },
}

/// The browser's own saved copy of a verified roster (from [`TabRoster::anchor`] and
/// [`TabRoster::saved`]), handed back to [`TabRoster::open`].
#[derive(Debug, Clone, Copy)]
pub struct SavedCopy<'a> {
    /// The anchor saved with the copy. It names the genesis the copy was verified from, which
    /// the checkpoint itself no longer carries.
    pub anchor: Anchor,
    /// The checkpoint bytes.
    pub checkpoint: &'a [u8],
    /// The checkpoint pin bytes.
    pub pin: &'a [u8],
}

/// A roster head this browser verified before, kept when its saved copy can no longer be read
/// (a copy saved under older roster rules, #951). A replay from genesis must reach exactly this
/// head; see [`TabRoster::open_reaching`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeenHead {
    /// The deployment the head belongs to.
    pub deployment: DeploymentId,
    /// The generation of the head.
    pub generation: u64,
    /// The digest of the change at that generation (the genesis digest at generation 0).
    pub head: Digest,
}

impl SeenHead {
    /// The head named by the pin bytes of an old saved copy. Change digests do not depend on the
    /// checkpoint rules version, so the head of a copy saved under older rules is the head the
    /// current verifier computes for the same change. Its state digest is not used.
    ///
    /// # Errors
    /// [`PinError::Malformed`] when the bytes are not a pin.
    pub fn from_pin_bytes(bytes: &[u8]) -> Result<Self, PinError> {
        let pin = Pin::from_bytes(bytes).map_err(|_| PinError::Malformed)?;
        Ok(Self {
            deployment: pin.deployment,
            generation: pin.generation,
            head: pin.head,
        })
    }

    /// Refuse `head` when it is at this generation and is not this head. A replay checks every
    /// head it reaches, so the first diverging change is refused before any change after it.
    fn check(&self, head: &infraternal_roster::HeadTuple) -> Result<(), PinError> {
        if head.generation == self.generation && head.digest != self.head {
            return Err(PinError::Tampered(RosterError::PinMismatch));
        }
        Ok(())
    }
}

/// A roster this tab verified from its anchor.
pub struct TabRoster {
    /// The verified chain and its current view.
    verifier: Verifier,
    /// The deployment and genesis the roster was checked against.
    genesis: GenesisPin,
    /// The head digest at each generation this open verified, ascending: the starting
    /// generation (genesis or the saved copy) and each applied change. A first anchor's pin
    /// names a head at one generation, which may be below the newest one (contract
    /// first-anchor §8); 72 bytes per change, and an open applies few.
    heads: Vec<(u64, Digest)>,
}

impl TabRoster {
    /// Verify the roster from `anchor`, starting from the saved copy when there is one.
    ///
    /// - `saved` is this browser's own copy. It must name the same deployment and genesis
    ///   digest as `anchor`: a checkpoint no longer carries the genesis digest, so the copy's
    ///   saved anchor is what binds it to the roster this account trusts, and this check keeps
    ///   that binding inside the verifier rather than in each caller (#580 review P3.10). Its
    ///   generation raises the floor.
    /// - `genesis` is the server's genesis, needed only without a saved copy.
    /// - `changes` are the server's changes after the starting generation, in order. A change
    ///   already known is skipped. The list may stop early (the server can withhold newer
    ///   changes), but every change it does carry must verify.
    ///
    /// # Errors
    /// [`PinError::Missing`] with neither a saved copy nor genesis, [`PinError::Tampered`] when
    /// any check fails (including a saved copy of another deployment or genesis), and
    /// [`PinError::Rollback`] when the result is below the floor.
    pub fn open(
        anchor: &Anchor,
        saved: Option<SavedCopy<'_>>,
        genesis: Option<&[u8]>,
        changes: &[&[u8]],
    ) -> Result<Self, PinError> {
        Self::verify(anchor, saved, None, genesis, changes)
    }

    /// Verify the roster from genesis for a browser whose saved copy can no longer be read, and
    /// require the replay to pass through `seen`, the head that copy named (#951).
    ///
    /// The anchor's floor already keeps the result at or above `seen`'s generation, but a floor
    /// names no head: a keeper could serve another history of the same length that leaves out a
    /// removal this browser already verified. Here the change at `seen`'s generation must be
    /// exactly `seen`'s head, checked as the replay reaches it, so no change after a diverging
    /// one is applied. `seen`'s generation also raises the floor, so a replay that stops short of
    /// it is a rollback.
    ///
    /// # Errors
    /// As [`TabRoster::open`] without a saved copy, plus [`PinError::Tampered`] when `seen`
    /// names another deployment or the replay reaches another head at its generation.
    pub fn open_reaching(
        anchor: &Anchor,
        seen: SeenHead,
        genesis: Option<&[u8]>,
        changes: &[&[u8]],
    ) -> Result<Self, PinError> {
        Self::verify(anchor, None, Some(seen), genesis, changes)
    }

    /// The verification behind [`TabRoster::open`] and [`TabRoster::open_reaching`].
    fn verify(
        anchor: &Anchor,
        saved: Option<SavedCopy<'_>>,
        seen: Option<SeenHead>,
        genesis: Option<&[u8]>,
        changes: &[&[u8]],
    ) -> Result<Self, PinError> {
        let mut floor = anchor.floor;
        if let Some(seen) = &seen {
            if seen.deployment != anchor.genesis.deployment {
                return Err(PinError::Tampered(RosterError::WrongDeployment));
            }
            floor = floor.max(seen.generation);
        }
        let mut verifier = match (saved, genesis) {
            (Some(saved), _) => {
                let pin = Pin::from_bytes(saved.pin).map_err(|_| PinError::Malformed)?;
                if pin.deployment != anchor.genesis.deployment
                    || saved.anchor.genesis.deployment != anchor.genesis.deployment
                {
                    return Err(PinError::Tampered(RosterError::WrongDeployment));
                }
                if saved.anchor.genesis.digest != anchor.genesis.digest {
                    return Err(PinError::Tampered(RosterError::PinMismatch));
                }
                floor = floor.max(pin.generation).max(saved.anchor.floor);
                Verifier::from_checkpoint(saved.checkpoint, &pin).map_err(PinError::Tampered)?
            }
            (None, Some(genesis)) => {
                Verifier::from_genesis(genesis, &anchor.genesis).map_err(PinError::Tampered)?
            }
            (None, None) => return Err(PinError::Missing),
        };
        let start = verifier.head();
        if let Some(seen) = &seen {
            seen.check(&start)?;
        }
        let mut heads = vec![(start.generation, start.digest)];
        for change in changes {
            match verifier.offer(change).map_err(PinError::Tampered)? {
                Offer::Applied => {
                    let head = verifier.head();
                    if let Some(seen) = &seen {
                        seen.check(&head)?;
                    }
                    heads.push((head.generation, head.digest));
                }
                Offer::Known | Offer::Stale => {}
                // The server skipped a change: keep what verified so far. Withholding is the one
                // thing a server can do; the floor check below still applies.
                Offer::Gap { .. } => break,
            }
        }
        let got = verifier.head().generation;
        if got < floor {
            return Err(PinError::Rollback { floor, got });
        }
        Ok(Self {
            verifier,
            genesis: anchor.genesis,
            heads,
        })
    }

    /// The verified generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.verifier.head().generation
    }

    /// The head digest at `generation`, when this open verified the chain through it: the
    /// starting generation or one of the changes it applied. `None` for a generation below the
    /// start (a saved copy already above it) or above the verified head.
    ///
    /// A first anchor (contract first-anchor §8) uses this for its head rule: with no saved copy
    /// at or above `pin.generation`, the tab verifies to at least that generation and requires
    /// `head_at(pin.generation) == Some(pin.head)`.
    #[must_use]
    pub fn head_at(&self, generation: u64) -> Option<Digest> {
        let at = self
            .heads
            .binary_search_by_key(&generation, |(g, _)| *g)
            .ok()?;
        self.heads.get(at).map(|(_, digest)| *digest)
    }

    /// The deployment and genesis digest this roster was verified against.
    #[must_use]
    pub fn genesis(&self) -> GenesisPin {
        self.genesis
    }

    /// The anchor to save and seal now: the same genesis with the floor raised to this roster.
    #[must_use]
    pub fn anchor(&self) -> Anchor {
        Anchor {
            genesis: self.genesis,
            floor: self.generation(),
        }
    }

    /// This roster's checkpoint and pin bytes, for the browser's own saved copy. Reopening from
    /// them verifies only the changes after this generation.
    #[must_use]
    pub fn saved(&self) -> (Vec<u8>, Vec<u8>) {
        let (checkpoint, pin) = self.verifier.checkpoint();
        (checkpoint, pin.to_bytes())
    }

    /// The verified roster state, for the join page's "which operation".
    pub(crate) fn state(&self) -> std::sync::Arc<infraternal_roster::RosterState> {
        self.verifier.view()
    }

    /// The raw composite identity key the roster lists for `host_id`, or `None` when the host is
    /// not a roster member. The host's 16-byte ID is its roster installation ID.
    #[must_use]
    pub fn node_identity(&self, host_id: [u8; 16]) -> Option<Vec<u8>> {
        self.verifier
            .view()
            .machine(&InstallationId(host_id))
            .map(|machine| machine.identity_key.0.to_vec())
    }
}

/// WebAssembly bindings for [`TabRoster`]. Errors are strings starting with the [`PinError`]
/// kind (`missing:`, `tampered:`, `rollback:`, `malformed:`) so the tab can tell "no roster
/// yet" apart from evidence of tampering.
#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::{Anchor, PinError, SavedCopy, SeenHead, TabRoster};
    use wasm_bindgen::prelude::*;

    /// A roster the tab verified; see [`TabRoster`].
    #[wasm_bindgen]
    pub struct RosterPin(TabRoster);

    impl RosterPin {
        /// The verified roster, for the join approver (`crate::join::wasm`).
        pub(crate) fn inner(&self) -> &TabRoster {
            &self.0
        }
    }

    /// Turn a [`PinError`] into the `kind: detail` string the tab classifies.
    fn to_js(error: &PinError) -> JsValue {
        let kind = match error {
            PinError::Malformed => "malformed",
            PinError::Missing => "missing",
            PinError::Tampered(_) => "tampered",
            PinError::Rollback { .. } => "rollback",
        };
        JsValue::from_str(&format!("{kind}: {error}"))
    }

    /// Split `[u32 BE length][bytes]...` into slices.
    fn split(framed: &[u8]) -> Result<Vec<&[u8]>, PinError> {
        let mut out = Vec::new();
        let mut rest = framed;
        while !rest.is_empty() {
            let (len, tail) = rest.split_first_chunk::<4>().ok_or(PinError::Malformed)?;
            let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| PinError::Malformed)?;
            if tail.len() < len {
                return Err(PinError::Malformed);
            }
            let (change, tail) = tail.split_at(len);
            out.push(change);
            rest = tail;
        }
        Ok(out)
    }

    #[wasm_bindgen]
    impl RosterPin {
        /// Verify a roster; see [`TabRoster::open`]. `saved_anchor`, `saved_checkpoint` and
        /// `saved_pin` come together or not at all, and `changes` is `[u32 BE length][change]...`.
        /// `seen_pin` is the pin of a copy saved under older roster rules, given only without a
        /// saved copy: the replay must then reach its head ([`TabRoster::open_reaching`]).
        ///
        /// # Errors
        /// A `kind: detail` string (see the module docs).
        #[wasm_bindgen(constructor)]
        // wasm-bindgen hands optional byte arrays over as owned vectors.
        #[allow(clippy::needless_pass_by_value)]
        pub fn new(
            anchor: &[u8],
            saved_anchor: Option<Vec<u8>>,
            saved_checkpoint: Option<Vec<u8>>,
            saved_pin: Option<Vec<u8>>,
            genesis: Option<Vec<u8>>,
            changes: &[u8],
            seen_pin: Option<Vec<u8>>,
        ) -> Result<Self, JsValue> {
            let anchor = Anchor::from_bytes(anchor).map_err(|e| to_js(&e))?;
            let saved = match (&saved_anchor, &saved_checkpoint, &saved_pin) {
                (Some(saved_anchor), Some(checkpoint), Some(pin)) => Some(SavedCopy {
                    anchor: Anchor::from_bytes(saved_anchor).map_err(|e| to_js(&e))?,
                    checkpoint,
                    pin,
                }),
                (None, None, None) => None,
                _ => return Err(to_js(&PinError::Malformed)),
            };
            let changes = split(changes).map_err(|e| to_js(&e))?;
            match (saved, seen_pin) {
                (saved, None) => TabRoster::open(&anchor, saved, genesis.as_deref(), &changes),
                (None, Some(seen)) => {
                    let seen = SeenHead::from_pin_bytes(&seen).map_err(|e| to_js(&e))?;
                    TabRoster::open_reaching(&anchor, seen, genesis.as_deref(), &changes)
                }
                // A readable saved copy supersedes an old one; both at once is a caller bug.
                (Some(_), Some(_)) => Err(PinError::Malformed),
            }
            .map(Self)
            .map_err(|e| to_js(&e))
        }

        /// The head digest (64 bytes) at `generation`, or `undefined` when this open did not
        /// verify that generation; see [`TabRoster::head_at`]. `generation` is exact (a
        /// `BigInt`), since it comes from an anchor record.
        #[must_use]
        pub fn head_at(&self, generation: u64) -> Option<Vec<u8>> {
            self.0.head_at(generation).map(|digest| digest.0.to_vec())
        }

        /// The genesis digest (64 bytes) this roster was verified against.
        #[must_use]
        pub fn genesis_digest(&self) -> Vec<u8> {
            self.0.genesis().digest.0.to_vec()
        }

        /// The verified generation (a roster has far fewer than 2^53 generations).
        #[allow(clippy::cast_precision_loss)]
        #[must_use]
        pub fn generation(&self) -> f64 {
            self.0.generation() as f64
        }

        /// The anchor bytes to save and seal now.
        #[must_use]
        pub fn anchor(&self) -> Vec<u8> {
            self.0.anchor().to_bytes()
        }

        /// The checkpoint bytes for the browser's saved copy.
        #[must_use]
        pub fn checkpoint(&self) -> Vec<u8> {
            self.0.saved().0
        }

        /// The pin bytes for the browser's saved copy.
        #[must_use]
        pub fn pin(&self) -> Vec<u8> {
            self.0.saved().1
        }

        /// The composite identity key the roster lists for the 16-byte `host_id`, or
        /// `undefined` when the host is not a roster member.
        #[must_use]
        pub fn node_identity(&self, host_id: &[u8]) -> Option<Vec<u8>> {
            self.0.node_identity(host_id.try_into().ok()?)
        }
    }
}
