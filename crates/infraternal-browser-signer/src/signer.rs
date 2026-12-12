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
//! The seed is made on the device ([`RosterSigner::generate`]) and leaves it only wrapped under a
//! passkey's PRF output (the wrap is the app's job, with the platform's HKDF and AES-GCM, under
//! `infraternal_roster::ceremony::SIGNER_WRAP_LABEL`). The app opens the wrap at sign-in and
//! holds the seed in page memory for the signed-in session (Q-U5KEY, `apps/tracer/src/
//! roster-signer.ts`), so a sign-in never loads this WebAssembly. It makes a signer here only
//! when something is signed, and frees it right after; a signature needs no further
//! authentication within the session.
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

use infraternal_roster::{
    AccountId, AdminId, CompositeKey, GenesisPin, LocalAdminKey, RosterError,
    ceremony::{AdminSignedGenesis, GenesisOffer, sign_offer},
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
}

/// WebAssembly bindings for [`RosterSigner`]. Errors are plain strings.
#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::{RosterSigner, SECRET_KEY_BYTES};
    use wasm_bindgen::prelude::*;

    /// The tab's roster signer; see [`RosterSigner`].
    #[wasm_bindgen]
    pub struct TabSigner(RosterSigner);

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

    /// A new random seed, returned once to be wrapped, with its signer.
    #[wasm_bindgen]
    pub struct TabNewSigner {
        /// The seed, taken once by [`TabNewSigner::take_seed`].
        seed: Option<zeroize::Zeroizing<[u8; SECRET_KEY_BYTES]>>,
        /// The signer, taken once by [`TabNewSigner::take_signer`].
        signer: Option<RosterSigner>,
    }

    #[wasm_bindgen]
    impl TabNewSigner {
        /// Make a new seed.
        ///
        /// # Errors
        /// The platform random source failed.
        #[wasm_bindgen(constructor)]
        pub fn new() -> Result<Self, JsValue> {
            let (seed, signer) =
                RosterSigner::generate().map_err(|_| JsValue::from_str("random failed"))?;
            Ok(Self {
                seed: Some(seed),
                signer: Some(signer),
            })
        }

        /// The seed bytes, once; the caller wraps and then zeroes them.
        #[must_use]
        pub fn take_seed(&mut self) -> Option<Vec<u8>> {
            self.seed.take().map(|seed| seed.to_vec())
        }

        /// The signer, once.
        #[must_use]
        pub fn take_signer(&mut self) -> Option<TabSigner> {
            self.signer.take().map(TabSigner)
        }
    }

    #[wasm_bindgen]
    impl TabSigner {
        /// The signer for an unwrapped 64-byte seed.
        ///
        /// # Errors
        /// The seed is not 64 bytes.
        #[wasm_bindgen(constructor)]
        pub fn new(seed: &[u8]) -> Result<Self, JsValue> {
            let seed: &[u8; SECRET_KEY_BYTES] = seed
                .try_into()
                .map_err(|_| JsValue::from_str("seed is not 64 bytes"))?;
            Ok(Self(RosterSigner::from_seed(seed)))
        }

        /// The composite public key.
        #[must_use]
        pub fn public_key(&self) -> Vec<u8> {
            self.0.public_key()
        }

        /// Sign a genesis offer as an admin of the 16-byte `account`.
        ///
        /// # Errors
        /// The refusal, as text.
        pub fn sign_genesis(&self, offer: &[u8], account: &[u8]) -> Result<TabGenesis, JsValue> {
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
}
