//! Web Push message encryption (RFC 8291) and the VAPID token (RFC 8292).
//!
//! Every browser push service accepts exactly one message format: an
//! `aes128gcm` body (RFC 8188) keyed from an ECDH P-256 exchange with the
//! browser's subscription key, and a short ES256 token that names our server.
//! There is no other choice to make here, and no post-quantum variant exists
//! in the standard (#770 Q1). We keep the exposure small instead: the
//! encrypted payload holds only a notice word (`kind`) and a random tap id,
//! never a title or content; the service worker picks the title for each
//! word. The app fetches the details over our own channel after sign-in.
//!
//! Everything uses the OpenSSL the server already links for WebAuthn, so this
//! module adds no crate.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private, Public},
    sign::Signer,
    symm::{Cipher, encrypt_aead},
};

/// The record size we announce in the header. Our payloads are a few hundred
/// bytes, so the whole message is always one record.
const RECORD_SIZE: u32 = 4096;
/// The largest plaintext we encrypt. Push services accept 4096 bytes of body;
/// the header (86) and the tag (16) and the delimiter (1) leave this much.
pub(crate) const MAX_PLAINTEXT: usize = 3993;

/// Why a message or token could not be built. Kept coarse on purpose: the
/// caller only logs it and never shows key material.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CryptoError {
    /// The browser's public key or auth secret is not a valid RFC 8291 key.
    BadSubscriptionKey,
    /// The payload is larger than one record.
    TooLarge,
    /// OpenSSL refused an operation.
    Backend,
}

impl From<openssl::error::ErrorStack> for CryptoError {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Self::Backend
    }
}

/// The browser's half of a subscription: its P-256 public key (uncompressed,
/// 65 bytes) and its 16-byte auth secret, as `PushSubscription.getKey()`
/// returns them.
pub(crate) struct SubscriptionKey {
    /// The browser's public key, uncompressed SEC1 (`0x04 || X || Y`).
    pub(crate) public: [u8; 65],
    /// The browser's random auth secret.
    pub(crate) auth: [u8; 16],
}

impl SubscriptionKey {
    /// Decode the base64url `p256dh` and `auth` strings a browser sends and
    /// check that the key is a real point on P-256. Returns `None` for any
    /// malformed value, so a bad subscription is refused when it is saved,
    /// not when the first event fires.
    pub(crate) fn decode(p256dh: &str, auth: &str) -> Option<Self> {
        let public: [u8; 65] = B64.decode(p256dh).ok()?.try_into().ok()?;
        let auth: [u8; 16] = B64.decode(auth).ok()?.try_into().ok()?;
        public_key(&public).ok()?;
        Some(Self { public, auth })
    }
}

/// The P-256 group, used for every key in this module.
fn group() -> Result<EcGroup, CryptoError> {
    Ok(EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?)
}

/// Parse an uncompressed SEC1 point into an OpenSSL public key. OpenSSL
/// checks that the point is on the curve.
fn public_key(bytes: &[u8; 65]) -> Result<PKey<Public>, CryptoError> {
    if bytes[0] != 0x04 {
        return Err(CryptoError::BadSubscriptionKey);
    }
    let group = group()?;
    let mut context = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, bytes, &mut context)
        .map_err(|_| CryptoError::BadSubscriptionKey)?;
    let key = EcKey::from_public_key(&group, &point)?;
    key.check_key()
        .map_err(|_| CryptoError::BadSubscriptionKey)?;
    Ok(PKey::from_ec_key(key)?)
}

/// The uncompressed public point of a private key.
fn public_bytes(key: &EcKey<Private>) -> Result<[u8; 65], CryptoError> {
    let mut context = BigNumContext::new()?;
    let bytes =
        key.public_key()
            .to_bytes(key.group(), PointConversionForm::UNCOMPRESSED, &mut context)?;
    bytes.try_into().map_err(|_| CryptoError::Backend)
}

/// One HMAC-SHA-256. HKDF in RFC 8291 is only ever one block long, so
/// extract and expand are each a single HMAC (RFC 5869 with `L <= 32`).
fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], CryptoError> {
    let key = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
    for part in parts {
        signer.update(part)?;
    }
    signer
        .sign_to_vec()?
        .try_into()
        .map_err(|_| CryptoError::Backend)
}

/// Encrypt `plaintext` for one subscription with a fresh ephemeral key and
/// a fresh random salt. The result is the complete HTTP request body.
pub(crate) fn encrypt(to: &SubscriptionKey, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let group = group()?;
    let ephemeral = EcKey::generate(&group)?;
    let salt: [u8; 16] = rand::random();
    encrypt_with(to, plaintext, &ephemeral, &salt)
}

/// The deterministic core of [`encrypt`], split out so the RFC 8291
/// Appendix A vectors can drive it with a fixed key and salt.
fn encrypt_with(
    to: &SubscriptionKey,
    plaintext: &[u8],
    ephemeral: &EcKey<Private>,
    salt: &[u8; 16],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(CryptoError::TooLarge);
    }
    let as_public = public_bytes(ephemeral)?;
    let ua_public = public_key(&to.public)?;
    let ephemeral_pkey = PKey::from_ec_key(ephemeral.clone())?;
    let mut deriver = Deriver::new(&ephemeral_pkey)?;
    deriver.set_peer(&ua_public)?;
    let ecdh_secret = zeroize::Zeroizing::new(deriver.derive_to_vec()?);

    // RFC 8291 section 3.4: combine the ECDH secret with the auth secret.
    let prk_key = zeroize::Zeroizing::new(hmac(&to.auth, &[&ecdh_secret])?);
    let ikm = zeroize::Zeroizing::new(hmac(
        &*prk_key,
        &[b"WebPush: info\0", &to.public, &as_public, &[1]],
    )?);
    // RFC 8188 section 2.2: the content key and nonce from the salt.
    let prk = zeroize::Zeroizing::new(hmac(salt, &[&*ikm])?);
    let cek = zeroize::Zeroizing::new(hmac(&*prk, &[b"Content-Encoding: aes128gcm\0", &[1]])?);
    let nonce = hmac(&*prk, &[b"Content-Encoding: nonce\0", &[1]])?;

    // One record: the plaintext, then the last-record delimiter 0x02.
    let mut record = zeroize::Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
    record.extend_from_slice(plaintext);
    record.push(2);
    let mut tag = [0_u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_128_gcm(),
        &cek[..16],
        Some(&nonce[..12]),
        &[],
        &record,
        &mut tag,
    )?;

    // Header: salt, record size, key id length, key id (our ephemeral key).
    let mut body = Vec::with_capacity(86 + ciphertext.len() + tag.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(65);
    body.extend_from_slice(&as_public);
    body.extend_from_slice(&ciphertext);
    body.extend_from_slice(&tag);
    Ok(body)
}

/// The server's VAPID signing key (RFC 8292). One per server, created on
/// first start and kept in a 0600 file (`push::key_file`).
pub(crate) struct VapidKey {
    key: EcKey<Private>,
    /// The uncompressed public key, base64url. Browsers pass it to
    /// `pushManager.subscribe` as `applicationServerKey`, and every request
    /// repeats it in `Authorization: vapid k=...`.
    public: String,
}

impl VapidKey {
    /// A brand-new random key.
    pub(crate) fn generate() -> Result<Self, CryptoError> {
        let group = group()?;
        Self::from_key(EcKey::generate(&group)?)
    }

    /// Load a key saved by [`Self::to_der`].
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        let key = PKey::private_key_from_pkcs8(der)?.ec_key()?;
        if key.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
            return Err(CryptoError::Backend);
        }
        Self::from_key(key)
    }

    /// Wrap an OpenSSL key and cache its public half.
    fn from_key(key: EcKey<Private>) -> Result<Self, CryptoError> {
        let public = B64.encode(public_bytes(&key)?);
        Ok(Self { key, public })
    }

    /// The PKCS#8 DER form, for storage.
    pub(crate) fn to_der(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        Ok(zeroize::Zeroizing::new(
            PKey::from_ec_key(self.key.clone())?.private_key_to_pkcs8()?,
        ))
    }

    /// The public key, base64url, for `applicationServerKey`.
    pub(crate) fn public(&self) -> &str {
        &self.public
    }

    /// The `Authorization` header value for one push request.
    ///
    /// `audience` is the push service origin (`https://host`), `subject` our
    /// own origin, and the token lives `lifetime` seconds from `now` (push
    /// services refuse more than 24 hours).
    pub(crate) fn authorization(
        &self,
        audience: &str,
        subject: &str,
        now: i64,
        lifetime: i64,
    ) -> Result<String, CryptoError> {
        let header = B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = serde_json::json!({
            "aud": audience,
            "exp": now.saturating_add(lifetime),
            "sub": subject,
        });
        let claims = B64.encode(serde_json::to_vec(&claims).map_err(|_| CryptoError::Backend)?);
        let signing_input = format!("{header}.{claims}");
        let digest = openssl::sha::sha256(signing_input.as_bytes());
        let signature = EcdsaSig::sign(&digest, &self.key)?;
        // JWS wants the raw 64-byte `r || s`, not DER.
        let mut raw = [0_u8; 64];
        raw[..32].copy_from_slice(&signature.r().to_vec_padded(32)?);
        raw[32..].copy_from_slice(&signature.s().to_vec_padded(32)?);
        Ok(format!(
            "vapid t={signing_input}.{}, k={}",
            B64.encode(raw),
            self.public
        ))
    }
}

/// The receiver's side of RFC 8291, for tests: what a browser does to open a
/// message. Panics on any malformed body.
#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
pub(crate) fn decrypt(ua_private: &EcKey<Private>, auth: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let salt = &body[..16];
    assert_eq!(&body[16..20], &RECORD_SIZE.to_be_bytes());
    assert_eq!(body[20], 65);
    let as_public: [u8; 65] = body[21..86].try_into().unwrap();
    let ua_public = public_bytes(ua_private).unwrap();
    let own = PKey::from_ec_key(ua_private.clone()).unwrap();
    let peer = public_key(&as_public).unwrap();
    let mut deriver = Deriver::new(&own).unwrap();
    deriver.set_peer(&peer).unwrap();
    let ecdh = deriver.derive_to_vec().unwrap();
    let prk_key = hmac(auth, &[&ecdh]).unwrap();
    let ikm = hmac(
        &prk_key,
        &[b"WebPush: info\0", &ua_public, &as_public, &[1]],
    )
    .unwrap();
    let prk = hmac(salt, &[&ikm]).unwrap();
    let cek = hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]).unwrap();
    let nonce = hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]]).unwrap();
    let (ciphertext, tag) = body[86..].split_at(body.len() - 86 - 16);
    let mut plain = openssl::symm::decrypt_aead(
        Cipher::aes_128_gcm(),
        &cek[..16],
        Some(&nonce[..12]),
        &[],
        ciphertext,
        tag,
    )
    .unwrap();
    assert_eq!(plain.pop(), Some(2));
    plain
}

/// The uncompressed public key of a test browser key, base64url, as
/// `PushSubscription.getKey("p256dh")` would give it.
#[cfg(test)]
pub(crate) fn test_browser_key() -> (EcKey<Private>, String) {
    let group = group().unwrap();
    let key = EcKey::generate(&group).unwrap();
    let public = B64.encode(public_bytes(&key).unwrap());
    (key, public)
}

/// RFC 8291 and RFC 8292 checks: the published vector, round trips, key
/// validation and the size limit.
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::bn::BigNum;

    /// Decode a base64url test value; the RFC prints them wrapped.
    fn b64(value: &str) -> Vec<u8> {
        let value: String = value.split_whitespace().collect();
        B64.decode(value).unwrap()
    }

    /// A private key from its raw scalar, with its public point computed.
    fn key_from_scalar(scalar: &[u8]) -> EcKey<Private> {
        let group = group().unwrap();
        let private = BigNum::from_slice(scalar).unwrap();
        let mut context = BigNumContext::new().unwrap();
        let mut public = EcPoint::new(&group).unwrap();
        public
            .mul_generator2(&group, &private, &mut context)
            .unwrap();
        EcKey::from_private_components(&group, &private, &public).unwrap()
    }

    /// RFC 8291 section 5 and Appendix A: the exact body for the example.
    #[test]
    fn matches_the_rfc_8291_example_byte_for_byte() {
        let sender = key_from_scalar(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"));
        assert_eq!(
            public_bytes(&sender).unwrap().to_vec(),
            b64("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg
                 Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
        );
        let to = SubscriptionKey::decode(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
            "BTBZMqHH6r4Tts7J_aSIgg",
        )
        .unwrap();
        let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt_with(
            &to,
            b"When I grow up, I want to be a watermelon",
            &sender,
            &salt,
        )
        .unwrap();
        assert_eq!(
            body,
            b64(
                "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml
                 mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT
                 pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
            )
        );
    }

    /// A real send opens with the browser's key, and two sends of the same
    /// text differ, because each uses a new salt and a new key.
    #[test]
    fn a_fresh_message_opens_with_the_browser_key_and_differs_each_time() {
        let browser = EcKey::generate(&group().unwrap()).unwrap();
        let auth: [u8; 16] = rand::random();
        let to = SubscriptionKey::decode(
            &B64.encode(public_bytes(&browser).unwrap()),
            &B64.encode(auth),
        )
        .unwrap();
        let one = encrypt(&to, b"{\"kind\":\"approval\"}").unwrap();
        let two = encrypt(&to, b"{\"kind\":\"approval\"}").unwrap();
        assert_ne!(one, two, "salt and ephemeral key are fresh per message");
        assert_eq!(decrypt(&browser, &auth, &one), b"{\"kind\":\"approval\"}");
    }

    /// A point off the curve, a compressed point or a short auth secret is
    /// refused when the subscription is saved, not at send time.
    #[test]
    fn malformed_subscription_keys_are_refused_when_saved() {
        let auth = B64.encode([7_u8; 16]);
        // Not on the curve.
        let mut off_curve = [0_u8; 65];
        off_curve[0] = 4;
        off_curve[64] = 1;
        assert!(SubscriptionKey::decode(&B64.encode(off_curve), &auth).is_none());
        // Compressed form is not what browsers send.
        assert!(SubscriptionKey::decode(&B64.encode([2_u8; 33]), &auth).is_none());
        // Short auth secret.
        let browser = EcKey::generate(&group().unwrap()).unwrap();
        let public = B64.encode(public_bytes(&browser).unwrap());
        assert!(SubscriptionKey::decode(&public, &B64.encode([7_u8; 15])).is_none());
        assert!(SubscriptionKey::decode(&public, &auth).is_some());
    }

    /// A plaintext that would not fit one 4096-byte record is refused.
    #[test]
    fn a_payload_larger_than_one_record_is_refused() {
        let browser = EcKey::generate(&group().unwrap()).unwrap();
        let to = SubscriptionKey {
            public: public_bytes(&browser).unwrap(),
            auth: [1; 16],
        };
        assert_eq!(
            encrypt(&to, &[b'a'; MAX_PLAINTEXT + 1]),
            Err(CryptoError::TooLarge)
        );
        assert_eq!(encrypt(&to, &[b'a'; MAX_PLAINTEXT]).unwrap().len(), 4096);
    }

    /// The token verifies with the advertised key, carries the claims push
    /// services check, and survives a save and load of the key.
    #[test]
    fn the_vapid_token_verifies_with_the_advertised_key() {
        let saved = VapidKey::generate().unwrap();
        let key = VapidKey::from_der(&saved.to_der().unwrap()).unwrap();
        assert_eq!(key.public(), saved.public());
        let header = key
            .authorization(
                "https://web.push.apple.com",
                "https://example.test",
                1000,
                43_200,
            )
            .unwrap();
        let rest = header.strip_prefix("vapid t=").unwrap();
        let (token, k) = rest.split_once(", k=").unwrap();
        assert_eq!(k, key.public());
        let mut parts = token.split('.');
        let (h, c, s) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        let claims: serde_json::Value = serde_json::from_slice(&B64.decode(c).unwrap()).unwrap();
        assert_eq!(claims["aud"], "https://web.push.apple.com");
        assert_eq!(claims["sub"], "https://example.test");
        assert_eq!(claims["exp"], 44_200);
        let raw = B64.decode(s).unwrap();
        let signature = EcdsaSig::from_private_components(
            BigNum::from_slice(&raw[..32]).unwrap(),
            BigNum::from_slice(&raw[32..]).unwrap(),
        )
        .unwrap();
        let public: [u8; 65] = B64.decode(k).unwrap().try_into().unwrap();
        let verifier = public_key(&public).unwrap().ec_key().unwrap();
        let digest = openssl::sha::sha256(format!("{h}.{c}").as_bytes());
        assert!(signature.verify(&digest, &verifier).unwrap());
    }
}
