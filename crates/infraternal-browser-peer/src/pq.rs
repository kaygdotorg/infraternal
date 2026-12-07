//! Post-quantum preshared key exchange and node authentication for browser mesh peers
//! (D434, D449, #580).
//!
//! `WireGuard`'s own handshake is X25519 only. D434 requires every key exchange to be hybrid, so
//! before the first `WireGuard` handshake the browser and the target node run one extra round
//! trip over the same relay link that derives a 32-byte `WireGuard` preshared key from a
//! post-quantum KEM. `WireGuard` then mixes that key into its Noise handshake, which makes the
//! session hybrid: an attacker must break both X25519 and the KEM to read the traffic.
//!
//! The same round trip lets the node prove its identity over the exchange, so the browser no
//! longer trusts the node's `WireGuard` key only because the coordinator's lease response named
//! it (J1689 P1, D427 untrusted-server boundary).
//!
//! ## Providers
//!
//! The message layout, the transcript and the key derivation (SHA-256 and HKDF-SHA256) live here.
//! The owner chose the libraries on 2026-12-05 (J1843 option e): libcrux ML-KEM, at the
//! ML-KEM-1024 size that D434 sets for the mesh preshared key, and the
//! shared composite ML-DSA-65 + Ed25519 scheme, in [`providers`]. They sit behind four narrow
//! traits so each side's role stays explicit:
//!
//! - [`KemInitiator`] / [`KemResponder`]: the browser holds the decapsulation key; the node
//!   encapsulates to it.
//! - [`NodeProver`] / [`NodeVerifier`]: the node proves it holds its enrolled identity key over the
//!   transcript hash; the browser checks that proof against the identity it pinned for
//!   `target_host_id` (for example from the D449 roster).
//!
//! The browser needs the node's composite identity key pinned from a source the coordinator
//! cannot forge (the D449 roster). Without that pin the browser path refuses before it sends
//! anything and the terminal uses the server path. There is no classical-only fallback:
//! [`crate::LocalKey::connect`] requires a [`PresharedSecret`].
//!
//! ## Wire layout
//!
//! Each message travels as one or more relay datagrams on the pair's link, before any
//! `WireGuard` packet. A fragment is `[PQ_TAG][kind][index][count][payload ≤ PQ_FRAGMENT_PAYLOAD]`.
//! `PQ_TAG` (`0xF1`) can never start a `WireGuard` message, whose first byte is its type (1–4).
//!
//! - Hello (browser → node, kind 1): `[u16 BE ek_len][encapsulation key]`.
//! - Reply (node → browser, kind 2): `[u16 BE ct_len][ciphertext][u16 BE proof_len][proof]`.
//!
//! The transcript hash is
//! `SHA-256(TRANSCRIPT_LABEL || browser_wg || node_wg || target_host_id || pair_token ||
//! u16 ek_len || ek || u16 ct_len || ct)`, and the preshared key is
//! `HKDF-SHA256(salt = transcript, ikm = shared secret, info = PSK_INFO)`.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// First byte of every post-quantum handshake fragment. Never a `WireGuard` message type.
pub const PQ_TAG: u8 = 0xF1;

/// Fragment kind of the browser's hello carrying its encapsulation key.
pub const PQ_KIND_HELLO: u8 = 1;

/// Fragment kind of the node's reply carrying the ciphertext and its identity proof.
pub const PQ_KIND_REPLY: u8 = 2;

/// Fragment header length: tag, kind, index, count.
pub const PQ_FRAGMENT_HEADER: usize = 4;

/// Largest payload in one fragment, so a fragment plus relay framing fits one relay datagram.
pub const PQ_FRAGMENT_PAYLOAD: usize = 1_024;

/// Largest reassembled hello or reply. A reply is 4,945 bytes (an ML-KEM-1024 ciphertext plus a
/// composite ML-DSA-65 + Ed25519 proof), so it needs five fragments.
pub const MAX_PQ_MESSAGE_BYTES: usize = 8 * 1024;

/// Most fragments one message may use (`MAX_PQ_MESSAGE_BYTES / PQ_FRAGMENT_PAYLOAD`).
const MAX_PQ_FRAGMENTS: usize = MAX_PQ_MESSAGE_BYTES / PQ_FRAGMENT_PAYLOAD;

/// Domain label that starts every transcript hash.
const TRANSCRIPT_LABEL: &[u8] = b"infraternal.browser.pq-handshake.v1";

/// HKDF info string for the derived `WireGuard` preshared key.
const PSK_INFO: &[u8] = b"infraternal.browser.wireguard-psk.v1";

/// Why the post-quantum exchange failed. Every failure is fatal for the attempt.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum PqError {
    /// A fragment or message was truncated, oversized, out of order, or of the wrong kind.
    #[error("malformed post-quantum handshake message")]
    Malformed,
    /// The KEM provider refused the key or ciphertext, or failed.
    #[error("post-quantum key encapsulation failed")]
    Kem,
    /// The node's identity proof did not verify for the expected host.
    #[error("node identity proof refused")]
    NodeProof,
    /// No provider is configured for this side of the exchange.
    #[error("post-quantum provider unavailable")]
    Unavailable,
}

/// A 32-byte `WireGuard` preshared key derived from the post-quantum exchange. Wiped on drop.
///
/// It is created only by [`initiator_finish`] and [`responder_reply`], so holding one proves the
/// exchange completed and, on the browser side, that the node proof verified.
pub struct PresharedSecret(Zeroizing<[u8; 32]>);

impl PresharedSecret {
    /// Borrow the key bytes to hand them to `WireGuard`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The browser side of the KEM: holds a fresh decapsulation key for one attempt.
pub trait KemInitiator {
    /// The public encapsulation key to send in the hello.
    fn encapsulation_key(&self) -> &[u8];
    /// Recover the shared secret from the node's ciphertext.
    ///
    /// # Errors
    /// Returns [`PqError::Kem`] if the ciphertext is invalid for this key.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqError>;
}

/// The node side of the KEM: encapsulates a fresh shared secret to the browser's key.
pub trait KemResponder {
    /// Return the ciphertext and the shared secret for `encapsulation_key`.
    ///
    /// # Errors
    /// Returns [`PqError::Kem`] if the key is malformed or the provider fails.
    fn encapsulate(
        &self,
        encapsulation_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), PqError>;
}

/// The node's identity: proves possession of its enrolled key over a transcript hash.
pub trait NodeProver {
    /// Produce the proof bytes for `transcript`.
    ///
    /// # Errors
    /// Returns [`PqError::Unavailable`] if the identity key cannot be used.
    fn prove(&self, transcript: &[u8; 32]) -> Result<Vec<u8>, PqError>;
}

/// The browser's check of the node's identity proof.
pub trait NodeVerifier {
    /// Accept `proof` only if the identity pinned for `target_host_id` signed `transcript`.
    ///
    /// The transcript already binds `node_wg`, so a verified proof also authenticates the
    /// node's `WireGuard` key.
    ///
    /// # Errors
    /// Returns [`PqError::NodeProof`] if the proof does not verify.
    fn verify(
        &self,
        target_host_id: &[u8; 16],
        transcript: &[u8; 32],
        proof: &[u8],
    ) -> Result<(), PqError>;
}

/// The identities both sides bind into the transcript. Both must agree on every field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The browser's `WireGuard` public key (also signed into its relay lease).
    pub browser_wg: [u8; 32],
    /// The target node's `WireGuard` public key.
    pub node_wg: [u8; 32],
    /// The target node's host identifier.
    pub target_host_id: [u8; 16],
    /// The relay pair token of this browser–node link.
    pub pair_token: [u8; 16],
}

/// Encode the browser's hello for `kem`.
///
/// # Errors
/// Returns [`PqError::Malformed`] if the encapsulation key does not fit a message.
pub fn initiator_hello(kem: &impl KemInitiator) -> Result<Vec<u8>, PqError> {
    let mut hello = Vec::new();
    put_field(&mut hello, kem.encapsulation_key())?;
    check_size(&hello)?;
    Ok(hello)
}

/// Answer a browser's hello on the node: encapsulate, prove identity, derive the preshared key.
///
/// # Errors
/// Returns [`PqError`] if the hello is malformed or a provider fails.
pub fn responder_reply(
    binding: &Binding,
    hello: &[u8],
    kem: &impl KemResponder,
    prover: &impl NodeProver,
) -> Result<(Vec<u8>, PresharedSecret), PqError> {
    let encapsulation_key = parse_hello(hello)?;
    let (ciphertext, shared) = kem.encapsulate(encapsulation_key)?;
    let transcript = transcript_hash(binding, encapsulation_key, &ciphertext)?;
    let proof = prover.prove(&transcript)?;
    let mut reply = Vec::with_capacity(4 + ciphertext.len() + proof.len());
    put_field(&mut reply, &ciphertext)?;
    put_field(&mut reply, &proof)?;
    check_size(&reply)?;
    Ok((reply, derive_psk(&shared, &transcript)))
}

/// Complete the exchange in the browser: check the node proof first, then decapsulate.
///
/// The proof is verified before the ciphertext is used, so a reply from anyone but the pinned
/// node never yields a key.
///
/// # Errors
/// Returns [`PqError`] if the reply is malformed, the proof is refused, or decapsulation fails.
pub fn initiator_finish(
    binding: &Binding,
    kem: &impl KemInitiator,
    reply: &[u8],
    verifier: &impl NodeVerifier,
) -> Result<PresharedSecret, PqError> {
    let (ciphertext, rest) = take_field(reply)?;
    let (proof, rest) = take_field(rest)?;
    if !rest.is_empty() {
        return Err(PqError::Malformed);
    }
    let transcript = transcript_hash(binding, kem.encapsulation_key(), ciphertext)?;
    verifier.verify(&binding.target_host_id, &transcript, proof)?;
    let shared = kem.decapsulate(ciphertext)?;
    Ok(derive_psk(&shared, &transcript))
}

/// Split one message into relay datagram fragments of `kind`.
///
/// # Errors
/// Returns [`PqError::Malformed`] for an empty or oversized message.
pub fn fragment(kind: u8, message: &[u8]) -> Result<Vec<Vec<u8>>, PqError> {
    if message.is_empty() {
        return Err(PqError::Malformed);
    }
    check_size(message)?;
    let chunks: Vec<&[u8]> = message.chunks(PQ_FRAGMENT_PAYLOAD).collect();
    let count = u8::try_from(chunks.len()).map_err(|_| PqError::Malformed)?;
    let mut out = Vec::with_capacity(chunks.len());
    for (index, chunk) in chunks.into_iter().enumerate() {
        let index = u8::try_from(index).map_err(|_| PqError::Malformed)?;
        let mut datagram = Vec::with_capacity(PQ_FRAGMENT_HEADER + chunk.len());
        datagram.extend_from_slice(&[PQ_TAG, kind, index, count]);
        datagram.extend_from_slice(chunk);
        out.push(datagram);
    }
    Ok(out)
}

/// Return whether a relay datagram is a post-quantum handshake fragment.
#[must_use]
pub fn is_pq_datagram(datagram: &[u8]) -> bool {
    datagram.first() == Some(&PQ_TAG)
}

/// In-order reassembly of one expected message kind from relay datagram fragments.
///
/// The relay keeps datagram order on one link, so a gap or a repeat is a protocol error and
/// fails the attempt instead of waiting: one attempt never holds more than
/// [`MAX_PQ_MESSAGE_BYTES`].
pub struct PqAssembler {
    /// The only kind this assembler accepts.
    kind: u8,
    /// Bytes collected so far.
    buffer: Vec<u8>,
    /// Index of the next expected fragment.
    next: u8,
    /// Fragment count announced by the first fragment, once seen.
    count: Option<u8>,
}

impl PqAssembler {
    /// Expect a message of `kind`.
    #[must_use]
    pub const fn new(kind: u8) -> Self {
        Self {
            kind,
            buffer: Vec::new(),
            next: 0,
            count: None,
        }
    }

    /// Add one fragment; return the whole message after its last fragment.
    ///
    /// # Errors
    /// Returns [`PqError::Malformed`] for a wrong tag or kind, a gap, a repeat, a changed count,
    /// an empty or oversized fragment, or a message over [`MAX_PQ_MESSAGE_BYTES`].
    pub fn push(&mut self, datagram: &[u8]) -> Result<Option<Vec<u8>>, PqError> {
        let Some((&[tag, kind, index, count], payload)) = datagram.split_first_chunk() else {
            return Err(PqError::Malformed);
        };
        let expected_count = *self.count.get_or_insert(count);
        if tag != PQ_TAG
            || kind != self.kind
            || index != self.next
            || count != expected_count
            || count == 0
            || usize::from(count) > MAX_PQ_FRAGMENTS
            || payload.is_empty()
            || payload.len() > PQ_FRAGMENT_PAYLOAD
            || (index + 1 < count && payload.len() != PQ_FRAGMENT_PAYLOAD)
        {
            return Err(PqError::Malformed);
        }
        self.buffer.extend_from_slice(payload);
        self.next += 1;
        if self.next == count {
            return Ok(Some(std::mem::take(&mut self.buffer)));
        }
        Ok(None)
    }
}

/// Return the encapsulation key from a hello.
fn parse_hello(hello: &[u8]) -> Result<&[u8], PqError> {
    let (key, rest) = take_field(hello)?;
    if !rest.is_empty() || key.is_empty() {
        return Err(PqError::Malformed);
    }
    Ok(key)
}

/// Hash every field both sides must agree on.
fn transcript_hash(
    binding: &Binding,
    encapsulation_key: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], PqError> {
    let ek_len = u16::try_from(encapsulation_key.len()).map_err(|_| PqError::Malformed)?;
    let ct_len = u16::try_from(ciphertext.len()).map_err(|_| PqError::Malformed)?;
    let mut hash = Sha256::new();
    hash.update(TRANSCRIPT_LABEL);
    hash.update(binding.browser_wg);
    hash.update(binding.node_wg);
    hash.update(binding.target_host_id);
    hash.update(binding.pair_token);
    hash.update(ek_len.to_be_bytes());
    hash.update(encapsulation_key);
    hash.update(ct_len.to_be_bytes());
    hash.update(ciphertext);
    Ok(hash.finalize().into())
}

/// Derive the `WireGuard` preshared key from the KEM secret, salted with the transcript.
fn derive_psk(shared: &[u8; 32], transcript: &[u8; 32]) -> PresharedSecret {
    let mut out = Zeroizing::new([0_u8; 32]);
    // Expanding 32 bytes from HKDF-SHA256 cannot exceed its 8,160-byte output limit, so the
    // error branch is unreachable; it still leaves an all-zero key rather than partial output.
    if Hkdf::<Sha256>::new(Some(transcript.as_slice()), shared.as_slice())
        .expand(PSK_INFO, &mut out[..])
        .is_err()
    {
        out.zeroize();
    }
    PresharedSecret(out)
}

/// Append a `u16 BE` length and the bytes.
fn put_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PqError> {
    let len = u16::try_from(bytes.len()).map_err(|_| PqError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Read one `u16 BE` length-prefixed field and return it with the remaining bytes.
fn take_field(bytes: &[u8]) -> Result<(&[u8], &[u8]), PqError> {
    let Some((len, rest)) = bytes.split_first_chunk::<2>() else {
        return Err(PqError::Malformed);
    };
    let len = usize::from(u16::from_be_bytes(*len));
    if rest.len() < len {
        return Err(PqError::Malformed);
    }
    Ok(rest.split_at(len))
}

/// Refuse messages over [`MAX_PQ_MESSAGE_BYTES`].
const fn check_size(message: &[u8]) -> Result<(), PqError> {
    if message.len() > MAX_PQ_MESSAGE_BYTES {
        return Err(PqError::Malformed);
    }
    Ok(())
}

/// The owner-chosen providers (2026-12-05, J1843 option e): libcrux ML-KEM-1024 for the KEM and
/// the shared composite ML-DSA-65 + Ed25519 scheme (`infraternal-sig`, unchanged) for the node
/// identity proof. Both are pure Rust and need no C compiler for wasm32.
pub mod providers {
    use super::{KemInitiator, KemResponder, NodeProver, NodeVerifier, PqError};
    use infraternal_sig::{PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, SecretKey, Signature};
    use libcrux_ml_kem::mlkem1024::{
        self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
    };
    use zeroize::Zeroizing;

    /// Composite signature context of node identity proofs. Never reuse it elsewhere.
    pub const NODE_PROOF_CONTEXT: &str = "infraternal browser node proof v1";

    /// Encoded ML-KEM-1024 encapsulation key length.
    pub const KEM_EK_BYTES: usize = 1_568;

    /// Encoded ML-KEM-1024 ciphertext length.
    pub const KEM_CT_BYTES: usize = 1_568;

    /// Draw `N` random bytes from the platform source (Web Crypto in a browser).
    fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, PqError> {
        let mut out = Zeroizing::new([0_u8; N]);
        getrandom::fill(out.as_mut_slice()).map_err(|_| PqError::Kem)?;
        Ok(out)
    }

    /// The browser's ML-KEM-1024 decapsulation key for one attempt. The private key never leaves
    /// this value. The pinned libcrux fork wipes it when it is dropped, and it lives for one
    /// handshake only.
    pub struct MlKem1024Initiator {
        /// The private decapsulation key.
        private: MlKem1024PrivateKey,
        /// The encoded public key sent in the hello.
        public: Vec<u8>,
    }

    impl MlKem1024Initiator {
        /// Generate a fresh key pair.
        ///
        /// # Errors
        /// Returns [`PqError::Kem`] if the platform has no random source.
        pub fn generate() -> Result<Self, PqError> {
            let seed = random::<64>()?;
            let pair = mlkem1024::generate_key_pair(*seed);
            let public = pair.pk().to_vec();
            let (private, _) = pair.into_parts();
            Ok(Self { private, public })
        }
    }

    impl KemInitiator for MlKem1024Initiator {
        fn encapsulation_key(&self) -> &[u8] {
            &self.public
        }

        fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqError> {
            let ciphertext: [u8; KEM_CT_BYTES] = ciphertext.try_into().map_err(|_| PqError::Kem)?;
            // ML-KEM rejects implicitly: a tampered ciphertext yields an unrelated secret, so the
            // `WireGuard` handshake then fails instead of this call.
            Ok(Zeroizing::new(mlkem1024::decapsulate(
                &self.private,
                &MlKem1024Ciphertext::from(ciphertext),
            )))
        }
    }

    /// The node's ML-KEM-1024 encapsulator.
    pub struct MlKem1024Responder;

    impl KemResponder for MlKem1024Responder {
        fn encapsulate(
            &self,
            encapsulation_key: &[u8],
        ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), PqError> {
            let key: [u8; KEM_EK_BYTES] = encapsulation_key.try_into().map_err(|_| PqError::Kem)?;
            let key = MlKem1024PublicKey::from(key);
            // FIPS 203 §7.2 input check before encapsulating to a peer's key.
            if !mlkem1024::validate_public_key(&key) {
                return Err(PqError::Kem);
            }
            let randomness = random::<32>()?;
            let (ciphertext, secret) = mlkem1024::encapsulate(&key, *randomness);
            Ok((ciphertext.as_slice().to_vec(), Zeroizing::new(secret)))
        }
    }

    /// The node's enrolled composite identity key, signing transcript hashes.
    pub struct CompositeNodeProver<'a> {
        /// The node's identity key (from its enrolment, D449).
        pub key: &'a SecretKey,
    }

    impl NodeProver for CompositeNodeProver<'_> {
        fn prove(&self, transcript: &[u8; 32]) -> Result<Vec<u8>, PqError> {
            self.key
                .sign(NODE_PROOF_CONTEXT, transcript)
                .map(|signature| signature.as_bytes().to_vec())
                .map_err(|_| PqError::Unavailable)
        }
    }

    /// The browser's pin of one node's composite identity key.
    ///
    /// The key must come from a source the coordinator cannot forge (the D449 passkey-signed
    /// roster), never from the lease response.
    pub struct PinnedNodeVerifier {
        /// The host this key belongs to.
        host: [u8; 16],
        /// The parsed composite public key.
        key: PublicKey,
    }

    impl PinnedNodeVerifier {
        /// Pin `key` (raw composite public key) for `host`.
        ///
        /// # Errors
        /// Returns [`PqError::NodeProof`] if the key has the wrong length or does not parse.
        pub fn new(host: [u8; 16], key: &[u8]) -> Result<Self, PqError> {
            let key: &[u8; PUBLIC_KEY_BYTES] = key.try_into().map_err(|_| PqError::NodeProof)?;
            let key = PublicKey::from_bytes(key).map_err(|_| PqError::NodeProof)?;
            Ok(Self { host, key })
        }
    }

    impl NodeVerifier for PinnedNodeVerifier {
        fn verify(
            &self,
            target_host_id: &[u8; 16],
            transcript: &[u8; 32],
            proof: &[u8],
        ) -> Result<(), PqError> {
            let signature: [u8; SIGNATURE_BYTES] =
                proof.try_into().map_err(|_| PqError::NodeProof)?;
            if *target_host_id != self.host {
                return Err(PqError::NodeProof);
            }
            self.key
                .verify(
                    NODE_PROOF_CONTEXT,
                    transcript,
                    &Signature::from_bytes(signature),
                )
                .map_err(|_| PqError::NodeProof)
        }
    }
}

/// Tests for the exchange, its fragmenting, and refusals.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::providers::{
        CompositeNodeProver, MlKem1024Initiator, MlKem1024Responder, PinnedNodeVerifier,
    };
    use super::*;
    use infraternal_sig::SecretKey;

    /// A fresh node identity and the browser's pin of it for host `[3; 16]`.
    fn identity() -> (SecretKey, PinnedNodeVerifier) {
        let key = SecretKey::generate().unwrap();
        let pin = PinnedNodeVerifier::new([3; 16], &key.public_key().to_bytes()).unwrap();
        (key, pin)
    }

    /// A fixed binding for one browser–node pair.
    const fn binding() -> Binding {
        Binding {
            browser_wg: [1; 32],
            node_wg: [2; 32],
            target_host_id: [3; 16],
            pair_token: [4; 16],
        }
    }

    /// Send `message` through fragment + reassembly and return what arrives.
    fn carry(kind: u8, message: &[u8]) -> Vec<u8> {
        let mut assembler = PqAssembler::new(kind);
        let fragments = fragment(kind, message).unwrap();
        let (last, first) = fragments.split_last().unwrap();
        for piece in first {
            assert!(is_pq_datagram(piece));
            assert!(assembler.push(piece).unwrap().is_none());
        }
        assembler.push(last).unwrap().unwrap()
    }

    /// Both sides derive the same key through fragmented messages, and the node proof verifies.
    #[test]
    fn exchange_derives_matching_keys_through_fragments() {
        let (node_key, pin) = identity();
        let kem = MlKem1024Initiator::generate().unwrap();
        let hello = carry(PQ_KIND_HELLO, &initiator_hello(&kem).unwrap());
        let prover = CompositeNodeProver { key: &node_key };
        let (reply, node_psk) =
            responder_reply(&binding(), &hello, &MlKem1024Responder, &prover).unwrap();
        assert_eq!(
            reply.len(),
            2 + super::providers::KEM_CT_BYTES + 2 + infraternal_sig::SIGNATURE_BYTES
        );
        assert!(
            reply.len() > 2 * PQ_FRAGMENT_PAYLOAD,
            "reply spans several fragments"
        );
        assert!(
            reply.len() <= MAX_PQ_MESSAGE_BYTES,
            "reply fits the message limit"
        );
        let reply = carry(PQ_KIND_REPLY, &reply);
        let browser_psk = initiator_finish(&binding(), &kem, &reply, &pin).unwrap();
        assert_eq!(browser_psk.as_bytes(), node_psk.as_bytes());
        assert_ne!(browser_psk.as_bytes(), &[0; 32]);
    }

    /// A reply proved by another identity, for another host, or over another binding is refused
    /// before any key is derived; a tampered ciphertext yields a different key.
    #[test]
    fn wrong_node_identity_or_binding_is_refused() {
        let (node_key, pin) = identity();
        let (impostor_key, _) = identity();
        let kem = MlKem1024Initiator::generate().unwrap();
        let hello = initiator_hello(&kem).unwrap();
        let impostor = CompositeNodeProver { key: &impostor_key };
        let (forged, _) =
            responder_reply(&binding(), &hello, &MlKem1024Responder, &impostor).unwrap();
        assert!(matches!(
            initiator_finish(&binding(), &kem, &forged, &pin),
            Err(PqError::NodeProof)
        ));

        // A genuine reply for a different node key (a coordinator substituting its own key).
        let prover = CompositeNodeProver { key: &node_key };
        let (genuine, node_psk) =
            responder_reply(&binding(), &hello, &MlKem1024Responder, &prover).unwrap();
        let mut swapped = binding();
        swapped.node_wg = [7; 32];
        assert!(matches!(
            initiator_finish(&swapped, &kem, &genuine, &pin),
            Err(PqError::NodeProof)
        ));

        // A verifier pinned to another host refuses.
        let other_host =
            PinnedNodeVerifier::new([5; 16], &node_key.public_key().to_bytes()).unwrap();
        assert!(matches!(
            initiator_finish(&binding(), &kem, &genuine, &other_host),
            Err(PqError::NodeProof)
        ));

        // A flipped ciphertext byte breaks the transcript, so the proof no longer verifies.
        let mut tampered = genuine.clone();
        tampered[10] ^= 0x01;
        assert!(matches!(
            initiator_finish(&binding(), &kem, &tampered, &pin),
            Err(PqError::NodeProof)
        ));
        assert_eq!(
            initiator_finish(&binding(), &kem, &genuine, &pin)
                .unwrap()
                .as_bytes(),
            node_psk.as_bytes()
        );
    }

    /// Truncated, trailing and wrongly sized fields, and a wrong-size KEM key, are refused.
    #[test]
    fn malformed_messages_are_refused() {
        let (node_key, pin) = identity();
        let prover = CompositeNodeProver { key: &node_key };
        let kem = MlKem1024Initiator::generate().unwrap();
        assert!(matches!(
            responder_reply(&binding(), &[0, 5, 1], &MlKem1024Responder, &prover),
            Err(PqError::Malformed)
        ));
        assert!(matches!(
            responder_reply(&binding(), &[0, 3, 1, 2, 3], &MlKem1024Responder, &prover),
            Err(PqError::Kem)
        ));
        let mut hello = initiator_hello(&kem).unwrap();
        hello.push(0);
        assert!(matches!(
            responder_reply(&binding(), &hello, &MlKem1024Responder, &prover),
            Err(PqError::Malformed)
        ));
        hello.pop();
        let (mut reply, _) =
            responder_reply(&binding(), &hello, &MlKem1024Responder, &prover).unwrap();
        reply.push(0);
        assert!(matches!(
            initiator_finish(&binding(), &kem, &reply, &pin),
            Err(PqError::Malformed)
        ));
        assert!(matches!(
            initiator_finish(&binding(), &kem, &reply[..10], &pin),
            Err(PqError::Malformed)
        ));
        assert!(PinnedNodeVerifier::new([3; 16], &[0; 10]).is_err());
    }

    /// The assembler refuses gaps, repeats, wrong kinds, changed counts and oversize messages.
    #[test]
    fn assembler_refuses_out_of_order_and_oversized_fragments() {
        let message = vec![0xab_u8; 3 * PQ_FRAGMENT_PAYLOAD + 5];
        let pieces = fragment(PQ_KIND_REPLY, &message).unwrap();
        assert_eq!(pieces.len(), 4);

        let mut gap = PqAssembler::new(PQ_KIND_REPLY);
        gap.push(&pieces[0]).unwrap();
        assert_eq!(gap.push(&pieces[2]), Err(PqError::Malformed));

        let mut repeat = PqAssembler::new(PQ_KIND_REPLY);
        repeat.push(&pieces[0]).unwrap();
        assert_eq!(repeat.push(&pieces[0]), Err(PqError::Malformed));

        let mut kind = PqAssembler::new(PQ_KIND_HELLO);
        assert_eq!(kind.push(&pieces[0]), Err(PqError::Malformed));

        let mut count = PqAssembler::new(PQ_KIND_REPLY);
        count.push(&pieces[0]).unwrap();
        let mut changed = pieces[1].clone();
        changed[3] = 5;
        assert_eq!(count.push(&changed), Err(PqError::Malformed));

        let mut short = PqAssembler::new(PQ_KIND_REPLY);
        let mut truncated = pieces[0].clone();
        truncated.pop();
        assert_eq!(short.push(&truncated), Err(PqError::Malformed));

        assert_eq!(
            fragment(PQ_KIND_REPLY, &vec![0; MAX_PQ_MESSAGE_BYTES + 1]),
            Err(PqError::Malformed)
        );
        let mut huge = PqAssembler::new(PQ_KIND_REPLY);
        assert_eq!(
            huge.push(&[PQ_TAG, PQ_KIND_REPLY, 0, 9, 1]),
            Err(PqError::Malformed)
        );
        assert!(!is_pq_datagram(&[1, 0, 0, 0]));
    }
}
