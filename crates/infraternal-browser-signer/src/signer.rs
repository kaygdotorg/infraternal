//! The person's roster signer in the tab (#801 U5, owner Q5 (c), Q-U5KEY), and the device side
//! of the genesis ceremony.
//!
//! This file is the whole signer: the logic and its WebAssembly bindings (the `wasm` module,
//! compiled for `wasm32` only). It names nothing from the crate around it, only the roster and
//! signature crates, so it compiles the same inside `infraternal-browser-signer` (its own module,
//! the split layout) and inside `infraternal-browser-peer` (the merged layout). See the crate
//! docs for the one line that folds it into the peer.
//!
//! # The seed
//!
//! Each person has one random 64-byte seed: 32 bytes seed the ML-DSA-65 half and 32 bytes the
//! Ed25519 half of their D434 composite signing key (`infraternal_sig::SecretKey::from_seed_bytes`).
//! The app makes the seed itself (`newSignerSeed` in `apps/tracer/src/roster-signer.ts`, Web
//! Crypto random bytes) and it leaves the device only wrapped under a passkey's PRF output (the
//! wrap is the app's job, with the platform's HKDF and AES-GCM, under
//! `infraternal_roster::ceremony::SIGNER_WRAP_LABEL`, for the signer's own PRF input). The app opens
//! the wrap only inside a ceremony that asks the person to authenticate (the owner's setup, adding a
//! passkey, approving a device; #926 P2-1, D504), never at a routine sign-in, and wipes the seed
//! when the ceremony ends; a sign-in never loads this WebAssembly. It makes a signer here only when
//! something is signed ([`wasm::TabSigner`], from the seed), and frees it right after.
//! [`RosterSigner::generate`] makes a seed in Rust, for tests and native callers.
//!
//! Every copy of the seed this module holds is wiped when it is dropped: the signer's key
//! (`infraternal_sig::SecretKey` wipes its seed), the admin key made for one signature, and the
//! copy of the JavaScript bytes that the WebAssembly binding receives in linear memory
//! (`TabSigner::new` takes it as an owned buffer and wipes it). Dropping alone is not enough in
//! WebAssembly: every move of a key through a function's frame (a return by value, a copied
//! argument, a digest's buffer) leaves the old bytes in the module's stack, which lives in the
//! same linear memory any later reader of the module sees, and Rust never clears it (#801, g4r5
//! review P1: the whole seed was still there after `free`). So each binding that touches the seed
//! or a link's secret does its work in a frame below its own and then wipes that whole region
//! (`wasm::scrubbed`), and the signer's key lives in a box, so only a pointer ever passes back
//! up through the frames that are not wiped. The JavaScript side wipes its own copies
//! (`roster-signer.ts`, `auth.ts`).
//!
//! What the wipe cannot reach, by design: the live key on the heap while a `TabSigner` exists
//! (it is the signer; `free` wipes it); the engine's own registers and native stack, which no
//! page script can read; and the JavaScript copies (the unwrapped seed the caller zeroes, and any
//! copy the garbage collector made before that).
//!
//! # Genesis
//!
//! [`RosterSigner::sign_genesis`] takes the server's offer, checks every host's possession proof,
//! adds this person's admin record and signs (`infraternal_roster::ceremony::sign_offer`). It
//! returns the bytes for `roster-genesis-finish` and the anchor the account keeps (its sealed
//! copy goes to `roster-anchor-save`), so the tab trusts this genesis from its own signature,
//! never from a later server answer.
//!
//! # The anchor
//!
//! The anchor is encoded here ([`SignedGenesis::anchor`]) in the `IRP1` form the browser peer's
//! `roster::Anchor` reads and the infraternal agent keeps on disk. The signer does not depend on
//! the peer for it, so the split module does not carry the mesh engine; the crate's tests pin the
//! two encodings to the same bytes.
//!
//! # Answering a join link
//!
//! The tab approves a device's join link with the admin key it holds from setup (D533, which
//! lifts D501's "a tab never vouches" for this one action only, until the browser extension can
//! hold an admin key). [`RosterSigner::answer_join`] is that answer, whole, inside this module, so
//! the admin key and the link's secret `s` never cross into JavaScript as a signature oracle:
//!
//! 1. It opens the device's offer again with `s` (`HostOffer::open`: `tag_machine`, the strict
//!    parse, the identity key; contract `contracts/join-link.md` §7 step 2). It does not take the
//!    browser peer's word for it.
//! 2. It rebuilds the roster state from the tab's verified head: the anchor, and the checkpoint
//!    and pin the browser peer's `RosterPin` verified and saved. The pin must name the anchor's
//!    deployment and reach at least its floor.
//! 3. It picks the operation from that state (`which_operation`, §7 "Which operation") and refuses
//!    when it is not the one the person saw and approved on the screen.
//! 4. It finds this person's admin record by public key, builds `AddMachine` (owner: the admin's
//!    account; no tags and no mesh addresses, which an admin sets later) or `ReplaceMachineKey`,
//!    and signs it (`propose_join`, which checks every proposal rule before and after signing).
//! 5. It computes `tag_approver` over the offer digest, the pin, the anchor's genesis digest, the
//!    proposal ID and the page's own origin; or `tag_anchor` for a device already in the roster.
//!
//! The answer goes to `/auth/link-propose`. When the roster moved before the keeper ordered it,
//! the page verifies the newer head in the browser peer and calls this again with it, at most
//! `MAX_RESIGNS` times (§7 step 5.3). Each call is independent: it holds nothing between calls.
//!
//! The JavaScript that feeds this module comes from the server, as for genesis: a hostile server
//! that serves the page could misuse the key. D533 accepts that limit; it is the same trust as
//! setup itself.

use infraternal_roster::{
    AccountId, AdminId, Checkpoint, CompositeKey, DeploymentId, Digest, GenesisPin, LocalAdminKey,
    Operation, Pin, RosterError,
    ceremony::{AdminSignedGenesis, GenesisOffer, sign_offer},
    join_link::{self, HostOffer, JoinOperation, JoinRefusal, JoinSecret, OfferError, TAG_BYTES},
};
use infraternal_sig::SECRET_KEY_BYTES;
use zeroize::Zeroizing;

/// Format marker at the start of an encoded anchor ("infraternal roster pin, version 1"). It must
/// stay equal to the browser peer's `roster::ANCHOR_MARKER`.
const ANCHOR_MARKER: [u8; 4] = *b"IRP1";

/// Encoded anchor size: marker, deployment ID, genesis digest and floor.
pub const ANCHOR_BYTES: usize = 4 + 32 + 64 + 8;

/// What the device sends and keeps after signing a genesis.
pub struct SignedGenesis {
    /// The signed part and admin signature for `roster-genesis-finish`.
    pub bytes: Vec<u8>,
    /// The deployment and digest of the genesis the keeper will finish.
    pub pin: GenesisPin,
    /// How many offered hosts were left out (no proof, a bad proof, a conflict).
    pub set_aside: usize,
}

impl SignedGenesis {
    /// The account's anchor at generation zero, as `marker | deployment | genesis digest |
    /// floor (big endian)`: exactly [`ANCHOR_BYTES`] bytes.
    #[must_use]
    pub fn anchor(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ANCHOR_BYTES);
        out.extend_from_slice(&ANCHOR_MARKER);
        out.extend_from_slice(&self.pin.deployment.0);
        out.extend_from_slice(&self.pin.digest.0);
        out.extend_from_slice(&0_u64.to_be_bytes());
        out
    }
}

/// One person's unlocked roster signing key, held for the session.
pub struct RosterSigner {
    /// The composite key. Its seed is wiped when the signer is dropped.
    secret: infraternal_sig::SecretKey,
}

impl RosterSigner {
    /// Make a new random seed and return it with its signer. The caller wraps the seed with
    /// each passkey and then zeroes its copy.
    ///
    /// # Errors
    /// The platform random source failed.
    pub fn generate() -> Result<(Zeroizing<[u8; SECRET_KEY_BYTES]>, Self), getrandom::Error> {
        let mut seed = Zeroizing::new([0; SECRET_KEY_BYTES]);
        getrandom::fill(&mut *seed)?;
        let signer = Self::from_seed(&seed);
        Ok((seed, signer))
    }

    /// The signer for an unwrapped seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; SECRET_KEY_BYTES]) -> Self {
        Self {
            secret: infraternal_sig::SecretKey::from_seed_bytes(Zeroizing::new(*seed)),
        }
    }

    /// The raw 1,984-byte composite public key, as the roster records it.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.secret.public_key().to_bytes().to_vec()
    }

    /// Sign the genesis `offer` (the encoded `GenesisOffer`) as an admin of `account`.
    ///
    /// # Errors
    /// The offer does not decode, the random admin ID fails, or the genesis it yields breaks a
    /// roster rule (for example a keeper key reused elsewhere).
    pub fn sign_genesis(
        &self,
        offer: &[u8],
        account: [u8; 16],
    ) -> Result<SignedGenesis, RosterError> {
        let offer = GenesisOffer::from_bytes(offer)?;
        let admin_id =
            AdminId::random().map_err(|_| RosterError::Signature("random admin ID failed"))?;
        // The admin signer borrows the same seed for this one signature; it is wiped on drop.
        let admin = LocalAdminKey::new(
            admin_id,
            AccountId(account),
            infraternal_sig::SecretKey::from_seed_bytes(Zeroizing::new(*self.secret.seed_bytes())),
        );
        let record = admin.record();
        debug_assert_eq!(
            record.key,
            CompositeKey::from_public(self.secret.public_key())
        );
        let AdminSignedGenesis {
            bytes,
            pin,
            set_aside,
            ..
        } = sign_offer(offer, &admin, record)?;
        Ok(SignedGenesis {
            bytes,
            pin,
            set_aside: set_aside.len(),
        })
    }

    /// Answer a device's join link as this person's admin key; see the module docs, "Answering
    /// a join link". `expected` is the operation the screen showed and the person approved.
    ///
    /// # Errors
    /// The first check that refused, as a [`JoinAnswerError`]. Nothing is signed then.
    pub fn answer_join(
        &self,
        secret: &JoinSecret,
        request: &JoinFields<'_>,
        head: &TabHead<'_>,
        origin: &str,
        expected: JoinOperation,
    ) -> Result<JoinAnswer, JoinAnswerError> {
        if !join_link::is_canonical_origin(origin) {
            return Err(JoinAnswerError::Origin);
        }
        let offer = HostOffer::open(secret, request.offer, request.identity_key, request.tag)
            .map_err(JoinAnswerError::Offer)?;
        let (state, pin, genesis) = head.state()?;
        let found = join_link::which_operation(&state, &offer);
        if found != expected {
            return Err(JoinAnswerError::Changed(found));
        }
        let offer_digest = join_link::offer_digest(request.offer);
        let origin_digest = join_link::origin_digest(origin);
        let op = match found {
            JoinOperation::AnchorOnly => {
                return Ok(JoinAnswer {
                    operation: found,
                    proposal: None,
                    tag: join_link::tag_anchor(
                        secret,
                        &offer_digest,
                        &pin,
                        &genesis.digest,
                        &origin_digest,
                    ),
                    pin,
                    genesis_digest: genesis.digest,
                });
            }
            JoinOperation::Refuse(why) => return Err(JoinAnswerError::Refused(why)),
            JoinOperation::Add | JoinOperation::Replace => found,
        };
        let me = CompositeKey::from_public(self.secret.public_key());
        let record = state
            .admins()
            .find(|admin| admin.key == me)
            .ok_or(JoinAnswerError::NotAdmin)?;
        let operation = if op == JoinOperation::Add {
            Operation::AddMachine(offer.record(record.account_id, None, None, Vec::new()))
        } else {
            Operation::ReplaceMachineKey(offer.replacement())
        };
        // The admin signer borrows the same seed for this one proposal; it is wiped on drop.
        let admin = LocalAdminKey::new(
            record.admin_id,
            record.account_id,
            infraternal_sig::SecretKey::from_seed_bytes(Zeroizing::new(*self.secret.seed_bytes())),
        );
        let proposal =
            join_link::propose_join(&state, operation, &admin).map_err(JoinAnswerError::Sign)?;
        let tag = join_link::tag_approver(
            secret,
            &offer_digest,
            &pin,
            &genesis.digest,
            &proposal.id(),
            &origin_digest,
        );
        Ok(JoinAnswer {
            operation: found,
            proposal: Some(proposal.to_bytes()),
            tag,
            pin,
            genesis_digest: genesis.digest,
        })
    }
}

/// What the server returned for a join request, exactly as it returned it: the raw offer bytes,
/// the device's 1,984-byte identity key, and `tag_machine`.
#[derive(Debug, Clone, Copy)]
pub struct JoinFields<'a> {
    /// The raw offer bytes (§5).
    pub offer: &'a [u8],
    /// The raw composite identity key whose SHA-256 the offer holds.
    pub identity_key: &'a [u8],
    /// `tag_machine` over the offer digest.
    pub tag: &'a [u8],
}

/// The tab's verified roster head, as the browser peer's `RosterPin` saved it: the account's
/// anchor (`IRP1`, [`ANCHOR_BYTES`]), and the checkpoint and pin at the verified head.
#[derive(Debug, Clone, Copy)]
pub struct TabHead<'a> {
    /// The anchor: deployment, genesis digest and floor.
    pub anchor: &'a [u8],
    /// The checkpoint encoding of the state at the head.
    pub checkpoint: &'a [u8],
    /// The pin of that checkpoint.
    pub pin: &'a [u8],
}

impl TabHead<'_> {
    /// The state at this head, its pin and the anchor's genesis. The checkpoint must match the
    /// pin byte for byte (`Checkpoint::verify`), the pin must name the anchor's deployment, and
    /// it must not be older than the anchor's floor.
    fn state(&self) -> Result<(infraternal_roster::RosterState, Pin, GenesisPin), JoinAnswerError> {
        let (genesis, floor) = decode_anchor(self.anchor).ok_or(JoinAnswerError::Anchor)?;
        let pin = Pin::from_bytes(self.pin).map_err(|_| JoinAnswerError::Anchor)?;
        if pin.deployment != genesis.deployment {
            return Err(JoinAnswerError::Roster(RosterError::WrongDeployment));
        }
        if pin.generation < floor {
            return Err(JoinAnswerError::Roster(RosterError::PinMismatch));
        }
        let state = Checkpoint::verify(self.checkpoint, &pin).map_err(JoinAnswerError::Roster)?;
        Ok((state, pin, genesis))
    }
}

/// Decode an `IRP1` anchor of exactly [`ANCHOR_BYTES`] into its genesis and floor.
fn decode_anchor(bytes: &[u8]) -> Option<(GenesisPin, u64)> {
    if bytes.len() != ANCHOR_BYTES || bytes[..4] != ANCHOR_MARKER {
        return None;
    }
    let deployment = DeploymentId(bytes[4..36].try_into().ok()?);
    let digest = Digest(bytes[36..100].try_into().ok()?);
    let floor = u64::from_be_bytes(bytes[100..108].try_into().ok()?);
    Some((GenesisPin { deployment, digest }, floor))
}

/// A signed answer to one join request, for `/auth/link-propose`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinAnswer {
    /// The operation answered: add, replace or anchor only.
    pub operation: JoinOperation,
    /// The proposal bytes; `None` for anchor only.
    pub proposal: Option<Vec<u8>>,
    /// `tag_approver` with a proposal, `tag_anchor` without one.
    pub tag: [u8; TAG_BYTES],
    /// The head the answer was made on.
    pub pin: Pin,
    /// The genesis digest from the anchor.
    pub genesis_digest: Digest,
}

/// Why the tab did not answer a join request. Nothing was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinAnswerError {
    /// The page's origin is not in canonical form.
    Origin,
    /// The secret, offer, tag or identity key did not check: the link doesn't match the request.
    Offer(OfferError),
    /// The anchor or pin bytes are malformed.
    Anchor,
    /// The head did not verify against the anchor and pin.
    Roster(RosterError),
    /// The roster now allows another operation than the one the person approved.
    Changed(JoinOperation),
    /// The roster allows no answer for this device.
    Refused(JoinRefusal),
    /// This person's key is not an admin key in the roster.
    NotAdmin,
    /// The proposal broke a roster rule or could not be signed.
    Sign(RosterError),
}

impl JoinAnswerError {
    /// The stable kind the page classifies the error by.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::Offer(_) => "offer",
            Self::Anchor | Self::Roster(_) => "roster",
            Self::Changed(_) => "changed",
            Self::Refused(_) => "refused",
            Self::NotAdmin => "admin",
            Self::Sign(_) => "sign",
        }
    }
}

impl std::fmt::Display for JoinAnswerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Origin => f.write_str("the page's origin is not canonical"),
            Self::Offer(error) => write!(f, "{error}"),
            Self::Anchor => f.write_str("the anchor or pin is malformed"),
            Self::Roster(error) => write!(f, "the roster head did not verify: {error}"),
            Self::Changed(found) => write!(f, "the roster now allows {}", operation_name(*found)),
            Self::Refused(why) => {
                write!(f, "{}", operation_name(JoinOperation::Refuse(*why)))
            }
            Self::NotAdmin => f.write_str("this key is not an admin key in the roster"),
            Self::Sign(error) => write!(f, "the proposal was refused: {error}"),
        }
    }
}

/// The stable name of an operation, the same words the browser peer's `JoinRequest.operation`
/// gives the page: `add`, `replace`, `anchor`, or `refuse:` and the reason.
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

/// The operation a person can approve, by the name the page uses: `add`, `replace` or
/// `anchor`. Any other name is `None`, so a refusal can never be passed in as "approved".
#[must_use]
pub fn approvable_operation(name: &str) -> Option<JoinOperation> {
    match name {
        "add" => Some(JoinOperation::Add),
        "replace" => Some(JoinOperation::Replace),
        "anchor" => Some(JoinOperation::AnchorOnly),
        _ => None,
    }
}

/// WebAssembly bindings for [`RosterSigner`]. Errors are plain strings.
///
/// Only what the web app uses is bound: the signer from a seed, the signed genesis and the answer
/// to a join link. The app makes and wraps the seed itself, so there is no binding that returns a
/// seed to JavaScript, and none that signs bytes JavaScript chose.
#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::{
        JoinAnswer, JoinFields, JoinSecret, RosterSigner, SECRET_KEY_BYTES, TabHead,
        approvable_operation, operation_name,
    };
    use wasm_bindgen::prelude::*;
    use zeroize::{Zeroize, Zeroizing};

    /// How much of the stack below a binding [`scrubbed`] wipes, in bytes.
    ///
    /// It must reach past the deepest frame any secret work can open. Measured on the shipped
    /// module without the wipe (#801 g4r5, painted stack): making the signer goes 78,088 bytes
    /// deep, a signed genesis 133,704, a signed join answer 130,072, a refused answer about 10 KB.
    /// Half a MiB is 3.9 times the deepest, and the whole stack is 1 MiB, so the wipe's own array
    /// always fits. The wipe costs about 30 µs a call in bun on hd01, beside 4 to 10 ms of signing;
    /// `apps/tracer/src/signer-stack-wipe.test.ts` fails if a call ever outruns it.
    const SCRUB_BYTES: usize = 512 * 1024;

    /// Run `work`, which may handle the seed or a link's secret, then wipe the stack it used.
    ///
    /// `work` runs inside [`below`], a frame under this one, so every stale copy it leaves sits
    /// under this frame's stack pointer; [`wipe_dead_stack`] then lays one zeroed array over that
    /// region. Only `work`'s result passes up through this frame, so it must hold nothing secret:
    /// public bytes, an error, or a box whose pointer is all that moves.
    #[inline(never)]
    fn scrubbed<T>(work: impl FnOnce() -> T) -> T {
        let out = below(work);
        wipe_dead_stack();
        out
    }

    /// Call `work` in a frame of its own, never inlined into [`scrubbed`], whose frame survives.
    #[inline(never)]
    fn below<T>(work: impl FnOnce() -> T) -> T {
        work()
    }

    /// Claim the [`SCRUB_BYTES`] of dead stack under the caller as one array and wipe it with
    /// writes the compiler may not drop, so nothing a finished call left there stays readable.
    #[inline(never)]
    #[allow(
        clippy::large_stack_arrays,
        reason = "the array exists to cover that much stack; it is the wipe itself"
    )]
    fn wipe_dead_stack() {
        let mut dead = [0_u64; SCRUB_BYTES / 8];
        dead.zeroize();
        core::hint::black_box(&dead);
    }

    /// The tab's roster signer; see [`RosterSigner`].
    ///
    /// The key is boxed so that making a signer returns a pointer: a key returned by value would
    /// be copied through the binding's own frames, above the region [`scrubbed`] wipes.
    #[wasm_bindgen]
    pub struct TabSigner(Box<RosterSigner>);

    /// The answer of [`TabSigner::sign_genesis`].
    #[wasm_bindgen]
    pub struct TabGenesis {
        /// Bytes for `roster-genesis-finish`.
        bytes: Vec<u8>,
        /// The anchor to seal and save.
        anchor: Vec<u8>,
        /// Hosts left out.
        set_aside: u32,
    }

    #[wasm_bindgen]
    impl TabGenesis {
        /// Bytes for `roster-genesis-finish`.
        #[must_use]
        pub fn bytes(&self) -> Vec<u8> {
            self.bytes.clone()
        }

        /// The 108-byte anchor to seal and save.
        #[must_use]
        pub fn anchor(&self) -> Vec<u8> {
            self.anchor.clone()
        }

        /// How many offered hosts were left out.
        #[must_use]
        pub fn set_aside(&self) -> u32 {
            self.set_aside
        }
    }

    #[wasm_bindgen]
    impl TabSigner {
        /// The signer for an unwrapped 64-byte seed.
        ///
        /// The binding copies the JavaScript bytes into this module's memory; taking them as an
        /// owned buffer lets that copy be wiped here, on every path, instead of being freed with
        /// the seed still in it. The key is expanded and boxed inside [`scrubbed`], so the copies
        /// that expansion leaves on the stack are wiped before this returns.
        ///
        /// # Errors
        /// The seed is not 64 bytes.
        #[wasm_bindgen(constructor)]
        pub fn new(seed: Vec<u8>) -> Result<Self, JsValue> {
            let seed = Zeroizing::new(seed);
            scrubbed(|| {
                let seed: &[u8; SECRET_KEY_BYTES] = seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| JsValue::from_str("seed is not 64 bytes"))?;
                Ok(Self(Box::new(RosterSigner::from_seed(seed))))
            })
        }

        /// The composite public key.
        #[must_use]
        pub fn public_key(&self) -> Vec<u8> {
            self.0.public_key()
        }

        /// Sign a genesis offer as an admin of the 16-byte `account`.
        ///
        /// Signing copies the seed into an admin key of its own, so it runs inside [`scrubbed`].
        ///
        /// # Errors
        /// The refusal, as text.
        pub fn sign_genesis(&self, offer: &[u8], account: &[u8]) -> Result<TabGenesis, JsValue> {
            scrubbed(|| {
                let account: [u8; 16] = account
                    .try_into()
                    .map_err(|_| JsValue::from_str("account is not 16 bytes"))?;
                let signed = self
                    .0
                    .sign_genesis(offer, account)
                    .map_err(|error| JsValue::from_str(&error.to_string()))?;
                Ok(TabGenesis {
                    anchor: signed.anchor(),
                    bytes: signed.bytes,
                    set_aside: u32::try_from(signed.set_aside).unwrap_or(u32::MAX),
                })
            })
        }

        /// Answer a device's join link; see [`RosterSigner::answer_join`].
        ///
        /// - `secret` is the link's 32-byte `s`, taken as an owned buffer so the copy in this
        ///   module's memory is wiped on every path. The caller zeroes its own array.
        /// - `offer`, `identity_key` and `tag_machine` are the server's bytes for the request.
        /// - `anchor`, `checkpoint` and `pin` are the tab's verified head (`RosterPin`).
        /// - `origin` is the page's own `location.origin`.
        /// - `operation` is what the person approved: `add`, `replace` or `anchor`.
        ///
        /// The secret's parsed copy and the signing both stay inside [`scrubbed`], on every path.
        ///
        /// # Errors
        /// A `kind: detail` string; the kinds are [`JoinAnswerError::kind`] and `secret`.
        #[allow(clippy::needless_pass_by_value)]
        pub fn answer_join(
            &self,
            secret: Vec<u8>,
            offer: &[u8],
            identity_key: &[u8],
            tag_machine: &[u8],
            anchor: &[u8],
            checkpoint: &[u8],
            pin: &[u8],
            origin: &str,
            operation: &str,
        ) -> Result<TabJoinAnswer, JsValue> {
            let secret = Zeroizing::new(secret);
            scrubbed(|| {
                let secret = JoinSecret::from_bytes(&secret)
                    .map_err(|_| JsValue::from_str("secret: the link's key is not 32 bytes"))?;
                let expected = approvable_operation(operation).ok_or_else(|| {
                    JsValue::from_str("changed: not an operation a person approves")
                })?;
                let answer = self
                    .0
                    .answer_join(
                        &secret,
                        &JoinFields {
                            offer,
                            identity_key,
                            tag: tag_machine,
                        },
                        &TabHead {
                            anchor,
                            checkpoint,
                            pin,
                        },
                        origin,
                        expected,
                    )
                    .map_err(|error| JsValue::from_str(&format!("{}: {error}", error.kind())))?;
                Ok(TabJoinAnswer(answer))
            })
        }
    }

    /// The answer of [`TabSigner::answer_join`], as `/auth/link-propose` takes it.
    #[wasm_bindgen]
    pub struct TabJoinAnswer(JoinAnswer);

    #[wasm_bindgen]
    impl TabJoinAnswer {
        /// `add`, `replace` or `anchor`.
        #[must_use]
        pub fn operation(&self) -> String {
            operation_name(self.0.operation).to_owned()
        }

        /// The proposal bytes, or `undefined` for anchor only.
        #[must_use]
        pub fn proposal(&self) -> Option<Vec<u8>> {
            self.0.proposal.clone()
        }

        /// `tag_approver` with a proposal, `tag_anchor` without one.
        #[must_use]
        pub fn tag(&self) -> Vec<u8> {
            self.0.tag.to_vec()
        }

        /// The pin the answer was made on.
        #[must_use]
        pub fn pin(&self) -> Vec<u8> {
            self.0.pin.to_bytes()
        }

        /// The genesis digest from the anchor.
        #[must_use]
        pub fn genesis_digest(&self) -> Vec<u8> {
            self.0.genesis_digest.0.to_vec()
        }
    }
}

/// The device side of the ceremony against the roster crate's own keeper countersignature.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use infraternal_roster::{
        DeploymentId, InstallMode, InstallationId, MachineKind, MachineRecord, Role, RoleKey,
        Verifier,
        ceremony::countersign_genesis,
        cutover::{GenesisRoles, InventoryEntry, prove_for_cutover},
    };

    /// A signer made from a seed signs a genesis the keeper countersigns and peers verify, with
    /// this person as its one admin, and the anchor names that genesis at generation zero.
    #[test]
    fn the_seed_signer_signs_a_genesis_peers_accept() {
        let (seed, first) = RosterSigner::generate().unwrap();
        let again = RosterSigner::from_seed(&seed);
        assert_eq!(
            first.public_key(),
            again.public_key(),
            "same seed, same key"
        );

        let keeper = RoleKey::generate().unwrap();
        let deployment = DeploymentId([2; 32]);
        // The server's own host (K1), which every genesis must hold.
        let host_secret = infraternal_sig::SecretKey::generate().unwrap();
        let host = MachineRecord {
            installation_id: InstallationId([6; 16]),
            owner: AccountId([8; 16]),
            identity_key: CompositeKey::from_public(host_secret.public_key()),
            wireguard_key: None,
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        };
        let offer = GenesisOffer {
            deployment,
            keeper: keeper.delegation(Role::Keeper, 1),
            inventory: vec![InventoryEntry {
                proof: Some(prove_for_cutover(&deployment, &host, &host_secret).unwrap()),
                record: host.clone(),
                legacy_fingerprint: None,
            }],
            roles: GenesisRoles {
                server_host: Some(host.installation_id),
                ..GenesisRoles::default()
            },
        };
        let signed = again.sign_genesis(&offer.to_bytes(), [8; 16]).unwrap();
        assert_eq!(signed.set_aside, 0);
        assert_eq!(signed.pin.deployment.0, deployment.0);
        let anchor = signed.anchor();
        assert_eq!(anchor.len(), ANCHOR_BYTES);
        assert_eq!(&anchor[..4], b"IRP1");
        assert_eq!(&anchor[4..36], &deployment.0);
        assert_eq!(&anchor[36..100], &signed.pin.digest.0);
        assert_eq!(&anchor[100..], &[0; 8], "generation zero");
        let done = countersign_genesis(&signed.bytes, &keeper).unwrap();
        assert_eq!(done.pin, signed.pin);
        let view = Verifier::from_genesis(&done.genesis, &done.pin)
            .unwrap()
            .view();
        let admin = view.admins().next().unwrap();
        assert_eq!(admin.account_id, AccountId([8; 16]));
        assert_eq!(admin.key.0.to_vec(), first.public_key());
        assert!(view.machine(&host.installation_id).is_some());
        assert!(again.sign_genesis(b"IGO0", [8; 16]).is_err());
    }

    // ---------------------------------------------------------------------------------------
    // Answering a join link (D533). Every answer is checked the way the device checks it
    // (`join_link::check_answer`, `check_proposal_for_offer`), then committed the way the keeper
    // commits it, so a wrong tag, pin, origin or operation fails here, not only in a later lane.
    // ---------------------------------------------------------------------------------------

    use infraternal_roster::{Offer, build::prove_possession, object::contexts};

    /// The page origin every test answers from.
    const ORIGIN: &str = "https://infra.example";

    /// A roster whose one admin is `signer`, with the server's host and, optionally, the joining
    /// device already live under `live` (its record and secret).
    struct World {
        signer: RosterSigner,
        keeper: RoleKey,
        verifier: Verifier,
        anchor: Vec<u8>,
        deployment: DeploymentId,
    }

    /// The fixed account of the admin.
    const ACCOUNT: [u8; 16] = [8; 16];

    /// A fresh deployment after setup: the genesis holds the server's own host only (join link
    /// §9), signed by the tab's admin and countersigned by the keeper. Every other device enters
    /// by a join link, as in [`World::join`].
    fn world() -> World {
        world_signed_by(RosterSigner::generate().unwrap().1).1
    }

    /// [`world`] with `signer` as its admin, also returning the genesis offer it signed.
    fn world_signed_by(signer: RosterSigner) -> (Vec<u8>, World) {
        let keeper = RoleKey::generate().unwrap();
        let deployment = DeploymentId([2; 32]);
        let host_secret = infraternal_sig::SecretKey::generate().unwrap();
        let host = MachineRecord {
            installation_id: InstallationId([6; 16]),
            owner: AccountId(ACCOUNT),
            identity_key: CompositeKey::from_public(host_secret.public_key()),
            wireguard_key: None,
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: Vec::new(),
        };
        let inventory = vec![InventoryEntry {
            proof: Some(prove_for_cutover(&deployment, &host, &host_secret).unwrap()),
            record: host.clone(),
            legacy_fingerprint: None,
        }];
        let offer = GenesisOffer {
            deployment,
            keeper: keeper.delegation(Role::Keeper, 1),
            inventory,
            roles: GenesisRoles {
                server_host: Some(host.installation_id),
                ..GenesisRoles::default()
            },
        };
        let offer = offer.to_bytes();
        let genesis = signer.sign_genesis(&offer, ACCOUNT).unwrap();
        assert_eq!(genesis.set_aside, 0);
        let anchor = genesis.anchor();
        let done = countersign_genesis(&genesis.bytes, &keeper).unwrap();
        let verifier = Verifier::from_genesis(&done.genesis, &done.pin).unwrap();
        let world = World {
            signer,
            keeper,
            verifier,
            anchor,
            deployment,
        };
        (offer, world)
    }

    // ---------------------------------------------------------------------------------------
    // The signing fixture for the shipped module's stack-wipe test
    // (`apps/tracer/src/signer-stack-wipe.test.ts`, g4r5 review). A bun test cannot make a host's
    // possession proof or a keeper's delegation, so this file carries, as public test bytes, a
    // genesis offer any seed can sign and a join the test admin's head can answer. The test
    // admin's seed is not stored: writer and readers derive it from a public label
    // ([`fixture_seed`]), so it is plainly no one's key. The file lives under `tests/`, which no
    // library build includes; only this test module and the two bun tests read it.
    // ---------------------------------------------------------------------------------------

    /// The public label the fixture's seed is the SHA-512 of. The bun tests derive it the same way.
    const FIXTURE_SEED_LABEL: &str = "infraternal test fixture: not a key";

    /// The fixture's text: comment lines start with `#`, every other line is `name hex`.
    const SIGNING_FIXTURE: &str = include_str!("../tests/fixtures/signing.txt");

    /// The fixture's fields, in order: the genesis offer with its account, then the join
    /// answer's inputs in [`super::wasm::TabSigner::answer_join`]'s argument order.
    const FIXTURE_FIELDS: [&str; 9] = [
        "genesis_offer",
        "account",
        "secret",
        "offer",
        "identity_key",
        "tag_machine",
        "anchor",
        "checkpoint",
        "pin",
    ];

    /// The fixture admin's seed: SHA-512 of [`FIXTURE_SEED_LABEL`], public by construction.
    fn fixture_seed() -> [u8; SECRET_KEY_BYTES] {
        use sha2::{Digest as _, Sha512};
        let mut seed = [0; SECRET_KEY_BYTES];
        seed.copy_from_slice(&Sha512::digest(FIXTURE_SEED_LABEL.as_bytes()));
        seed
    }

    /// Bytes as lowercase hex.
    fn to_hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
            hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        hex
    }

    /// The fixture's field `name`, decoded from hex.
    fn fixture_field(name: &str) -> Vec<u8> {
        let hex = SIGNING_FIXTURE
            .lines()
            .filter(|line| !line.starts_with('#'))
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Write a fresh fixture to the path in `INFRATERNAL_SIGNING_FIXTURE`. Run by hand when the
    /// roster's encodings change and [`the_signing_fixture_still_signs`] fails:
    /// `INFRATERNAL_SIGNING_FIXTURE=<path> cargo test -p infraternal-browser-signer
    /// write_signing_fixture -- --ignored --exact signer::tests::write_signing_fixture`.
    #[test]
    #[ignore = "writes the fixture file; run by hand"]
    fn write_signing_fixture() {
        use std::fmt::Write as _;
        let (genesis_offer, world) = world_signed_by(RosterSigner::from_seed(&fixture_seed()));
        let joining = device(9, infraternal_sig::SecretKey::generate().unwrap());
        world.answer(&joining, JoinOperation::Add).unwrap();
        let (checkpoint, pin) = world.head();
        let values: [Vec<u8>; 9] = [
            genesis_offer,
            ACCOUNT.to_vec(),
            joining.secret.to_vec(),
            joining.bytes.clone(),
            joining.offer.identity_key.0.to_vec(),
            joining.tag.to_vec(),
            world.anchor.clone(),
            checkpoint,
            pin.to_bytes(),
        ];
        let mut text = String::from(
            "# SPDX-License-Identifier: AGPL-3.0-only\n\
             # Public test bytes for the shipped signer's stack-wipe test; written by\n\
             # signer::tests::write_signing_fixture. The admin's seed is SHA-512 of the public\n\
             # label \"infraternal test fixture: not a key\" and is not stored here.\n",
        );
        for (name, value) in FIXTURE_FIELDS.iter().zip(values) {
            writeln!(text, "{name} {}", to_hex(&value)).unwrap();
        }
        let path = std::env::var("INFRATERNAL_SIGNING_FIXTURE").unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// The committed fixture still works, natively: the derived seed signs its genesis offer, and
    /// answers its join as an add on its head. If the roster's encodings change, this fails and
    /// [`write_signing_fixture`] makes a new one.
    #[test]
    fn the_signing_fixture_still_signs() {
        let signer = RosterSigner::from_seed(&fixture_seed());
        let account: [u8; 16] = fixture_field("account").try_into().unwrap();
        let genesis = signer
            .sign_genesis(&fixture_field("genesis_offer"), account)
            .unwrap();
        assert_eq!(genesis.set_aside, 0);
        let secret = JoinSecret::from_bytes(&fixture_field("secret")).unwrap();
        let answer = signer
            .answer_join(
                &secret,
                &JoinFields {
                    offer: &fixture_field("offer"),
                    identity_key: &fixture_field("identity_key"),
                    tag: &fixture_field("tag_machine"),
                },
                &TabHead {
                    anchor: &fixture_field("anchor"),
                    checkpoint: &fixture_field("checkpoint"),
                    pin: &fixture_field("pin"),
                },
                ORIGIN,
                JoinOperation::Add,
            )
            .unwrap();
        assert_eq!(answer.operation, JoinOperation::Add);
    }

    /// A device that runs `up` with a join link: its secret, identity key and tagged offer.
    struct Device {
        secret: [u8; 32],
        key: infraternal_sig::SecretKey,
        offer: HostOffer,
        bytes: Vec<u8>,
        tag: [u8; 32],
    }

    /// Device `id` with identity key `key`: its link secret (derived from `id`), its offer as
    /// `up` builds it, and the offer's `tag_machine`.
    fn device(id: u8, key: infraternal_sig::SecretKey) -> Device {
        let secret = [id ^ 0x5a; 32];
        let offer = HostOffer::new(
            InstallationId([id; 16]),
            CompositeKey::from_public(key.public_key()),
            None,
            InstallMode::System,
            None,
            format!("build-{id:02}"),
        )
        .unwrap();
        let bytes = offer.to_bytes();
        let tag = join_link::tag_machine(&s(&secret), &join_link::offer_digest(&bytes));
        Device {
            secret,
            key,
            offer,
            bytes,
            tag,
        }
    }

    /// The link secret for raw `bytes`.
    fn s(bytes: &[u8; 32]) -> JoinSecret {
        JoinSecret::from_bytes(bytes).unwrap()
    }

    /// The record a device holds when it is live with exactly its offer.
    fn live_record(device: &Device) -> MachineRecord {
        device
            .offer
            .record(AccountId(ACCOUNT), None, None, Vec::new())
    }

    impl World {
        /// The tab's verified head, as the browser peer saves it.
        fn head(&self) -> (Vec<u8>, Pin) {
            Checkpoint::encode(&self.verifier.view())
        }

        /// Answer `device` on the current head as the person approving `expected`.
        fn answer(
            &self,
            device: &Device,
            expected: JoinOperation,
        ) -> Result<JoinAnswer, JoinAnswerError> {
            let (checkpoint, pin) = self.head();
            self.signer.answer_join(
                &s(&device.secret),
                &JoinFields {
                    offer: &device.bytes,
                    identity_key: &device.offer.identity_key.0[..],
                    tag: &device.tag,
                },
                &TabHead {
                    anchor: &self.anchor,
                    checkpoint: &checkpoint,
                    pin: &pin.to_bytes(),
                },
                ORIGIN,
                expected,
            )
        }

        /// The device's checks on `answer` (§7 step 4), from its own secret and offer, at the
        /// answer's pin and the page origin it expects.
        fn device_checks(
            &self,
            device: &Device,
            answer: &JoinAnswer,
            origin: &str,
        ) -> Result<Option<join_link::Proposal>, String> {
            let checked = join_link::check_answer(
                &s(&device.secret),
                &join_link::offer_digest(&device.bytes),
                &answer.pin,
                &answer.genesis_digest,
                &join_link::origin_digest(origin),
                answer.proposal.as_deref(),
                &answer.tag,
            )
            .map_err(|e| e.to_string())?;
            if let Some(proposal) = &checked {
                assert_eq!(
                    answer.pin,
                    self.head().1,
                    "the device checks a proposal at the pin it was made on"
                );
                join_link::check_proposal_for_offer(&self.verifier.view(), proposal, &device.offer)
                    .map_err(|e| e.to_string())?;
            }
            Ok(checked)
        }

        /// What the server and keeper do once the device signed: attach its proof, order it on
        /// the head, and apply it.
        fn commit(&mut self, device: &Device, proposal: join_link::Proposal) {
            let subject =
                prove_possession(&self.deployment, proposal.operation(), &device.key).unwrap();
            let mut delta = proposal.attach_possession(subject);
            let digest = delta.digest();
            delta.keeper_sig = Some(self.keeper.sign(contexts::ORDER, &digest.0).unwrap());
            assert_eq!(
                self.verifier.offer(&delta.to_bytes()).unwrap(),
                Offer::Applied
            );
        }

        /// Join `device` the way the product does: the tab approves an add, the device checks
        /// it, the keeper commits it. Afterwards the device is live with exactly its offer.
        fn join(&mut self, device: &Device) {
            let answer = self.answer(device, JoinOperation::Add).unwrap();
            let proposal = self
                .device_checks(device, &answer, ORIGIN)
                .unwrap()
                .unwrap();
            self.commit(device, proposal);
            assert!(device.offer.is_live_in(&self.verifier.view()));
        }
    }

    /// A new device: the tab signs `AddMachine` for exactly its offer, owned by the admin's
    /// account with no tags or mesh addresses; the device's own checks pass; the keeper's commit
    /// applies; and the device is then live with its offer.
    #[test]
    fn the_tab_adds_a_new_device_the_device_accepts() {
        let mut world = world();
        let joining = device(9, infraternal_sig::SecretKey::generate().unwrap());
        let answer = world.answer(&joining, JoinOperation::Add).unwrap();
        assert_eq!(answer.operation, JoinOperation::Add);
        let proposal = world
            .device_checks(&joining, &answer, ORIGIN)
            .unwrap()
            .unwrap();
        match proposal.operation() {
            Operation::AddMachine(record) => {
                assert_eq!(
                    *record,
                    live_record(&joining),
                    "owner, no tags, no mesh addresses"
                );
            }
            other => panic!("not an add: {other:?}"),
        }
        assert!(matches!(
            proposal.delta().approver,
            Some(infraternal_roster::Approver::Admin(_))
        ));
        world.commit(&joining, proposal);
        assert!(joining.offer.is_live_in(&world.verifier.view()));
    }

    /// The approver tag binds the page's origin, the pin and the anchor's genesis: a device
    /// expecting another origin, or given another genesis or tag, refuses the answer.
    #[test]
    fn the_answer_binds_origin_pin_and_genesis() {
        let world = world();
        let joining = device(9, infraternal_sig::SecretKey::generate().unwrap());
        let answer = world.answer(&joining, JoinOperation::Add).unwrap();
        assert!(
            world
                .device_checks(&joining, &answer, "https://other.example")
                .is_err()
        );
        let mut wrong_genesis = answer.clone();
        wrong_genesis.genesis_digest.0[0] ^= 1;
        assert!(
            world
                .device_checks(&joining, &wrong_genesis, ORIGIN)
                .is_err()
        );
        let mut wrong_tag = answer.clone();
        wrong_tag.tag[0] ^= 1;
        assert!(world.device_checks(&joining, &wrong_tag, ORIGIN).is_err());
        let mut wrong_pin = answer.clone();
        wrong_pin.pin.generation += 1;
        assert!(
            join_link::check_answer(
                &s(&joining.secret),
                &join_link::offer_digest(&joining.bytes),
                &wrong_pin.pin,
                &wrong_pin.genesis_digest,
                &join_link::origin_digest(ORIGIN),
                wrong_pin.proposal.as_deref(),
                &wrong_pin.tag,
            )
            .is_err()
        );
        // An approver tag never passes as an anchor tag.
        assert!(
            join_link::check_answer(
                &s(&joining.secret),
                &join_link::offer_digest(&joining.bytes),
                &answer.pin,
                &answer.genesis_digest,
                &join_link::origin_digest(ORIGIN),
                None,
                &answer.tag,
            )
            .is_err()
        );
        // The anchor's genesis is the one tagged.
        assert_eq!(&answer.genesis_digest.0[..], &world.anchor[36..100]);
        // A page origin that is not canonical signs nothing.
        assert_eq!(
            world
                .signer
                .answer_join(
                    &s(&joining.secret),
                    &JoinFields {
                        offer: &joining.bytes,
                        identity_key: &joining.offer.identity_key.0[..],
                        tag: &joining.tag,
                    },
                    &TabHead {
                        anchor: &world.anchor,
                        checkpoint: &world.head().0,
                        pin: &world.head().1.to_bytes(),
                    },
                    "https://Infra.example/",
                    JoinOperation::Add,
                )
                .unwrap_err(),
            JoinAnswerError::Origin
        );
    }

    /// A device live under other keys gets `ReplaceMachineKey` with exactly its new keys; one
    /// live with exactly its offer gets the anchor alone. Each passes the device's checks, and
    /// approving any other operation than the roster allows signs nothing.
    #[test]
    fn replace_and_anchor_follow_the_roster_and_only_what_was_approved() {
        // A device that joined, then runs `up` again with new keys: the roster lists it under
        // its old keys, so only `ReplaceMachineKey` may be signed.
        let mut world = world();
        world.join(&device(9, infraternal_sig::SecretKey::generate().unwrap()));
        let rekeyed = device(9, infraternal_sig::SecretKey::generate().unwrap());
        for wrong in [JoinOperation::Add, JoinOperation::AnchorOnly] {
            assert_eq!(
                world.answer(&rekeyed, wrong).unwrap_err(),
                JoinAnswerError::Changed(JoinOperation::Replace)
            );
        }
        let answer = world.answer(&rekeyed, JoinOperation::Replace).unwrap();
        assert_eq!(answer.operation, JoinOperation::Replace);
        let proposal = world
            .device_checks(&rekeyed, &answer, ORIGIN)
            .unwrap()
            .unwrap();
        assert_eq!(
            *proposal.operation(),
            Operation::ReplaceMachineKey(rekeyed.offer.replacement())
        );
        world.commit(&rekeyed, proposal);
        assert!(rekeyed.offer.is_live_in(&world.verifier.view()));

        // The same device asks again, now live with exactly its offer: the anchor alone.
        for wrong in [JoinOperation::Add, JoinOperation::Replace] {
            assert_eq!(
                world.answer(&rekeyed, wrong).unwrap_err(),
                JoinAnswerError::Changed(JoinOperation::AnchorOnly)
            );
        }
        let answer = world.answer(&rekeyed, JoinOperation::AnchorOnly).unwrap();
        assert_eq!(answer.operation, JoinOperation::AnchorOnly);
        assert!(answer.proposal.is_none());
        assert_eq!(world.device_checks(&rekeyed, &answer, ORIGIN), Ok(None));
    }

    /// The roster moved (another device joined) after the first answer: that proposal no longer
    /// passes on the new head, and answering again on the verified newer head names that head,
    /// passes the device's checks and commits.
    #[test]
    fn a_resign_on_a_moved_head_names_the_new_head() {
        let mut world = world();
        let first = device(9, infraternal_sig::SecretKey::generate().unwrap());
        let second = device(10, infraternal_sig::SecretKey::generate().unwrap());
        let stale = world.answer(&second, JoinOperation::Add).unwrap();
        let answer = world.answer(&first, JoinOperation::Add).unwrap();
        let proposal = world
            .device_checks(&first, &answer, ORIGIN)
            .unwrap()
            .unwrap();
        world.commit(&first, proposal);

        let stale_proposal =
            join_link::Proposal::from_bytes(stale.proposal.as_deref().unwrap()).unwrap();
        assert!(join_link::check_proposal(&world.verifier.view(), &stale_proposal).is_err());
        let again = world.answer(&second, JoinOperation::Add).unwrap();
        assert_eq!(again.pin, world.head().1);
        assert_ne!(again.pin, stale.pin);
        let proposal = world
            .device_checks(&second, &again, ORIGIN)
            .unwrap()
            .unwrap();
        assert_eq!(proposal.delta().header.parent, world.head().1.head);
        world.commit(&second, proposal);
        assert!(second.offer.is_live_in(&world.verifier.view()));
    }

    /// What the tab refuses to sign: a secret that is not the link's, a head that is not the
    /// anchor's or is below its floor or does not match its pin, and a key that is no admin's.
    #[test]
    fn the_tab_signs_nothing_it_cannot_check() {
        let world = world();
        let joining = device(9, infraternal_sig::SecretKey::generate().unwrap());
        let (checkpoint, pin) = world.head();
        let answer = |secret: &[u8; 32],
                      anchor: &[u8],
                      checkpoint: &[u8],
                      pin: &[u8],
                      who: &RosterSigner| {
            who.answer_join(
                &s(secret),
                &JoinFields {
                    offer: &joining.bytes,
                    identity_key: &joining.offer.identity_key.0[..],
                    tag: &joining.tag,
                },
                &TabHead {
                    anchor,
                    checkpoint,
                    pin,
                },
                ORIGIN,
                JoinOperation::Add,
            )
        };
        let pin_bytes = pin.to_bytes();
        assert!(
            answer(
                &joining.secret,
                &world.anchor,
                &checkpoint,
                &pin_bytes,
                &world.signer
            )
            .is_ok()
        );
        assert!(matches!(
            answer(
                &[7; 32],
                &world.anchor,
                &checkpoint,
                &pin_bytes,
                &world.signer
            ),
            Err(JoinAnswerError::Offer(_))
        ));
        let mut other_deployment = world.anchor.clone();
        other_deployment[4] ^= 1;
        assert_eq!(
            answer(
                &joining.secret,
                &other_deployment,
                &checkpoint,
                &pin_bytes,
                &world.signer
            ),
            Err(JoinAnswerError::Roster(RosterError::WrongDeployment))
        );
        let mut raised_floor = world.anchor.clone();
        raised_floor[107] = 1;
        assert_eq!(
            answer(
                &joining.secret,
                &raised_floor,
                &checkpoint,
                &pin_bytes,
                &world.signer
            ),
            Err(JoinAnswerError::Roster(RosterError::PinMismatch))
        );
        let mut changed = checkpoint.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            answer(
                &joining.secret,
                &world.anchor,
                &changed,
                &pin_bytes,
                &world.signer
            ),
            Err(JoinAnswerError::Roster(RosterError::PinMismatch))
        );
        assert_eq!(
            answer(
                &joining.secret,
                &world.anchor[..107],
                &checkpoint,
                &pin_bytes,
                &world.signer
            ),
            Err(JoinAnswerError::Anchor)
        );
        let (_, stranger) = RosterSigner::generate().unwrap();
        assert_eq!(
            answer(
                &joining.secret,
                &world.anchor,
                &checkpoint,
                &pin_bytes,
                &stranger
            ),
            Err(JoinAnswerError::NotAdmin)
        );
    }

    /// Only `add`, `replace` and `anchor` can be approved; a refusal's name never can, and the
    /// names match the browser peer's words.
    #[test]
    fn only_answers_can_be_approved() {
        for name in ["add", "replace", "anchor"] {
            assert_eq!(operation_name(approvable_operation(name).unwrap()), name);
        }
        for name in ["refuse:retired", "Add", "", "anchor "] {
            assert_eq!(approvable_operation(name), None);
        }
    }

    /// The error kinds are the words the page classifies a refusal by (`join-engine.ts`), so
    /// each stays exactly as the page expects it.
    #[test]
    fn the_error_kinds_are_the_pages_words() {
        let kinds = [
            (JoinAnswerError::Origin, "origin"),
            (JoinAnswerError::Anchor, "roster"),
            (JoinAnswerError::Changed(JoinOperation::Add), "changed"),
            (JoinAnswerError::NotAdmin, "admin"),
        ];
        for (error, kind) in kinds {
            assert_eq!(error.kind(), kind);
        }
    }
}
