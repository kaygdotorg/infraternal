//! Unlocking a signed-in device with a QR code (#609, D152, D153, D405).
//!
//! The device that cannot unlock (the new device) shows a QR code. A device that
//! is already unlocked (the phone) scans it, shows one confirmation, takes a
//! passkey tap, and sends the account key sealed so that only the new device can
//! read it. The server relays [`QrStart`], [`QrRequest`], [`QrApproval`] and
//! [`QrAnswer`]; it never receives the QR secret, a private key or the account
//! key.
//!
//! The key that seals the account key needs both the P-256 shared secret and the
//! 256-bit secret in the QR code, so a server that changes either public key
//! learns nothing and cannot forge an answer. This does not protect against a
//! server that ships bad code to the web app.
//!
//! Order of calls:
//! 1. New device: [`QrNewDevice::start`], send [`QrNewDevice::message`], pass the
//!    server's record to [`QrNewDevice::accept_record`], show
//!    [`QrNewDevice::qr_text`].
//! 2. Phone: [`QrScan::parse`], fetch the record by [`QrScan::request_id`],
//!    [`QrApprover::review`], show the confirmation, [`QrApprover::approve`],
//!    take a passkey tap bound to [`QrApproval::digest`], send the approval.
//! 3. New device: [`QrNewDevice::open`] with the server's answer.
//!
//! Nothing here reads a clock; callers pass the current Unix time.

use super::{
    AccountDek, KEY_BYTES, P256_PUBLIC_KEY_BYTES, SecretBytes, UnlockError, WRAP_CIPHERTEXT_BYTES,
    WRAP_NONCE_BYTES, decode_fixed_b64, validate_device_name, validate_id,
};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use aws_lc_rs::agreement;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use zeroize::Zeroizing;

/// How long a code can be used after it is shown (D153).
pub const QR_LIFETIME_SECS: i64 = 60;
/// How far apart two clocks may be before a code counts as expired.
pub const QR_CLOCK_SKEW_SECS: i64 = 10;
/// How long a phone remembers a request it approved. Longer than a request can
/// be accepted, so a code is approved at most once.
pub const QR_USED_RETENTION_SECS: i64 = 120;

/// Bytes of a request ID.
const REQUEST_ID_BYTES: usize = 32;
/// Bytes of the secret carried only in the QR code.
const QR_SECRET_BYTES: usize = KEY_BYTES;
/// Longest accepted web origin: `https://` and a 253-byte host name.
const MAX_ORIGIN_BYTES: usize = 261;
/// Longest accepted QR text: an origin, the path and three 43-character values.
const MAX_QR_TEXT_BYTES: usize = MAX_ORIGIN_BYTES + 160;
/// What follows the origin in a QR code. The values come after `#`, which a
/// browser does not send to the server.
const QR_PATH: &str = "/unlock#";
/// Domain of the digest a passkey tap is bound to.
const APPROVAL_DIGEST_DOMAIN: &[u8] = b"infraternal/secrets/qr/v1/approval\0";
/// Domain of the hash of the new device's public key.
const NEW_DEVICE_KEY_DOMAIN: &[u8] = b"infraternal/secrets/qr/v1/new-device-key\0";

/// What an approval allows. It is part of the sealing key, so an approval given
/// for one purpose can never serve another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QrPurpose {
    /// Give the new device the account key, to open the account's vaults.
    #[serde(rename = "vault-unlock")]
    VaultUnlock,
}

impl QrPurpose {
    /// The name used on the wire and in key derivation.
    const fn as_str(self) -> &'static str {
        match self {
            Self::VaultUnlock => "vault-unlock",
        }
    }
}

/// First message of the new device. The server adds the account and the device
/// from the session that sent it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrStart {
    /// What the approval will allow.
    pub purpose: QrPurpose,
    /// 32 random bytes, canonical unpadded base64url.
    pub request_id: String,
    /// Name the phone shows in its confirmation.
    pub device_name: String,
    /// The new device's one-time P-256 public key (65 bytes, base64url).
    pub public_key: String,
}

impl QrStart {
    /// Checks the form of every field. The server calls it before it keeps a
    /// request.
    ///
    /// # Errors
    /// Returns [`UnlockError`] for the first malformed field.
    pub fn validate(&self) -> Result<(), UnlockError> {
        decode_fixed_b64::<REQUEST_ID_BYTES>(&self.request_id, "request_id")?;
        validate_device_name(&self.device_name)?;
        decode_public_key(&self.public_key).map(drop)
    }
}

/// The server's record of an open request, read by both devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrRequest {
    /// What the approval will allow.
    pub purpose: QrPurpose,
    /// [`QrStart::request_id`].
    pub request_id: String,
    /// Account of the session that started the request.
    pub account_id: String,
    /// Device of the session that started the request.
    pub device_id: String,
    /// [`QrStart::device_name`].
    pub device_name: String,
    /// [`QrStart::public_key`].
    pub public_key: String,
    /// Network address the request came from, shown in the confirmation.
    pub source_address: String,
    /// Server time the request was made, in Unix seconds.
    pub created_at: i64,
    /// Server time the request ends, at most [`QR_LIFETIME_SECS`] later.
    pub expires_at: i64,
}

impl QrRequest {
    /// Checks the form of every field and that the request lives no longer than
    /// [`QR_LIFETIME_SECS`].
    ///
    /// # Errors
    /// Returns [`UnlockError`] for the first malformed field, or
    /// [`UnlockError::Expired`] for a lifetime that is too long or negative.
    pub fn validate(&self) -> Result<(), UnlockError> {
        decode_fixed_b64::<REQUEST_ID_BYTES>(&self.request_id, "request_id")?;
        validate_id(&self.account_id)?;
        validate_id(&self.device_id)?;
        validate_device_name(&self.device_name)?;
        decode_public_key(&self.public_key)?;
        if self.source_address.parse::<IpAddr>().is_err() {
            return Err(UnlockError::InvalidWrapField("source_address"));
        }
        if !(0..=QR_LIFETIME_SECS).contains(&self.expires_at.saturating_sub(self.created_at)) {
            return Err(UnlockError::Expired);
        }
        Ok(())
    }
}

/// The phone's approval. The server adds the approving device from the session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrApproval {
    /// The approved request.
    pub request_id: String,
    /// The phone's one-time P-256 public key (65 bytes, base64url).
    pub public_key: String,
    /// 12-byte AES-256-GCM nonce, base64url.
    pub nonce: String,
    /// The sealed account key (48 bytes, base64url).
    pub ciphertext: String,
}

impl QrApproval {
    /// Checks the form of every field. The server calls it before it keeps an
    /// approval.
    ///
    /// # Errors
    /// Returns [`UnlockError`] for the first malformed field.
    pub fn validate(&self) -> Result<(), UnlockError> {
        decode_fixed_b64::<REQUEST_ID_BYTES>(&self.request_id, "request_id")?;
        decode_public_key(&self.public_key)?;
        decode_fixed_b64::<WRAP_NONCE_BYTES>(&self.nonce, "nonce")?;
        decode_fixed_b64::<WRAP_CIPHERTEXT_BYTES>(&self.ciphertext, "ciphertext").map(drop)
    }

    /// A digest of exactly this approval, which the phone's passkey tap is bound
    /// to: base64url of SHA-256 over the domain and the four fields, each ended by
    /// `|`. No valid field holds that character.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut hash = Sha256::new().chain_update(APPROVAL_DIGEST_DOMAIN);
        for field in [
            &self.request_id,
            &self.public_key,
            &self.nonce,
            &self.ciphertext,
        ] {
            hash.update(field.as_bytes());
            hash.update(b"|");
        }
        B64.encode(hash.finalize())
    }
}

/// What the server hands the new device after an approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrAnswer {
    /// The approved request.
    pub request_id: String,
    /// Device of the session that approved.
    pub approver_device_id: String,
    /// [`QrApproval::public_key`].
    pub public_key: String,
    /// [`QrApproval::nonce`].
    pub nonce: String,
    /// [`QrApproval::ciphertext`].
    pub ciphertext: String,
    /// [`QrRequest::expires_at`].
    pub expires_at: i64,
}

/// Everything both devices must agree on for the sealed key to open.
struct Binding<'a> {
    /// What the approval allows.
    purpose: QrPurpose,
    /// Account both devices are signed in to.
    account_id: &'a str,
    /// The request.
    request_id: &'a str,
    /// The new device.
    device_id: &'a str,
    /// The approving device.
    approver_device_id: &'a str,
}

impl Binding<'_> {
    /// The key derivation context. No part can hold the `|` separator.
    fn info(&self) -> String {
        format!(
            "infraternal/secrets/qr/v1|{}|{}|{}|{}|{}",
            self.purpose.as_str(),
            self.account_id,
            self.request_id,
            self.device_id,
            self.approver_device_id,
        )
    }
}

/// Everything about one sealing besides the account key itself.
struct Seal {
    /// The AES-256-GCM key.
    key: SecretBytes,
    /// Authenticated context: the derivation context and the request's expiry.
    aad: String,
}

impl Seal {
    /// Derives the sealing key from the shared secret and the QR secret together.
    fn derive(
        shared_secret: &[u8],
        qr_secret: &[u8; QR_SECRET_BYTES],
        new_device_key: &[u8; P256_PUBLIC_KEY_BYTES],
        approver_key: &[u8; P256_PUBLIC_KEY_BYTES],
        binding: &Binding<'_>,
        expires_at: i64,
    ) -> Result<Self, UnlockError> {
        let mut input = Zeroizing::new(Vec::with_capacity(shared_secret.len() + QR_SECRET_BYTES));
        input.extend_from_slice(shared_secret);
        input.extend_from_slice(qr_secret);
        let salt = Sha256::new()
            .chain_update(new_device_key)
            .chain_update(approver_key)
            .finalize();
        let info = binding.info();
        let mut key = SecretBytes::zeroed();
        Hkdf::<Sha256>::new(Some(&salt), &input)
            .expand(info.as_bytes(), key.as_mut_slice())
            .map_err(|_| UnlockError::CryptoFailed)?;
        Ok(Self {
            key,
            aad: format!("{info}|{expires_at}"),
        })
    }

    /// The cipher keyed by [`Self::key`].
    fn cipher(&self) -> Result<Aes256Gcm, UnlockError> {
        Aes256Gcm::new_from_slice(self.key.as_slice()).map_err(|_| UnlockError::CryptoFailed)
    }

    /// Encrypts the account key.
    fn encrypt(
        &self,
        nonce: [u8; WRAP_NONCE_BYTES],
        account_dek: &AccountDek,
    ) -> Result<Vec<u8>, UnlockError> {
        self.cipher()?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: account_dek.as_bytes(),
                    aad: self.aad.as_bytes(),
                },
            )
            .map_err(|_| UnlockError::CryptoFailed)
    }

    /// Decrypts the account key.
    fn decrypt(
        &self,
        nonce: [u8; WRAP_NONCE_BYTES],
        ciphertext: &[u8],
    ) -> Result<AccountDek, UnlockError> {
        let plaintext = Zeroizing::new(
            self.cipher()?
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: self.aad.as_bytes(),
                    },
                )
                .map_err(|_| UnlockError::AuthenticationFailed)?,
        );
        AccountDek::from_slice(&plaintext).ok_or(UnlockError::AuthenticationFailed)
    }
}

/// A one-time P-256 key from the browser backend, consumed by the QR unlock exchange.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
type EphemeralKey = crate::browser_crypto::P256Key;

/// An owned agreement key created from native OS entropy.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
type EphemeralKey = agreement::PrivateKey;

/// Draw a fresh one-time P-256 key from Web Crypto.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn fresh_private_key() -> Result<EphemeralKey, UnlockError> {
    crate::browser_crypto::P256Key::generate().ok_or(UnlockError::CryptoFailed)
}

/// Draw the scalar from the OS. Imports can reject the rare out-of-range
/// value, so retry with fresh bytes and wipe each draw when it is done.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn fresh_private_key() -> Result<EphemeralKey, UnlockError> {
    for _ in 0..8 {
        let mut scalar = Zeroizing::new([0u8; 32]);
        crate::os_random::fill(scalar.as_mut()).map_err(|_| UnlockError::CryptoFailed)?;
        if let Ok(key) =
            agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, scalar.as_ref())
        {
            return Ok(key);
        }
    }
    Err(UnlockError::CryptoFailed)
}

/// Consume a one-time key and give its shared secret only to the seal derivation.
fn agree_once<T>(
    private: EphemeralKey,
    peer: &[u8],
    rejected: UnlockError,
    derive: impl FnOnce(&[u8]) -> Result<T, UnlockError>,
) -> Result<T, UnlockError> {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        let shared = private.agree(peer).ok_or(rejected)?;
        derive(shared.as_ref())
    }
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer);
        let result = agreement::agree(&private, peer, rejected, derive);
        drop(private);
        result
    }
}

/// A fresh one-time P-256 key pair and its uncompressed public point, from the browser backend.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn one_time_key() -> Result<(EphemeralKey, [u8; P256_PUBLIC_KEY_BYTES]), UnlockError> {
    let private = fresh_private_key()?;
    let public = private.public_key();
    Ok((private, public))
}

/// A fresh one-time P-256 key pair and its uncompressed public point, from AWS-LC.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn one_time_key() -> Result<(EphemeralKey, [u8; P256_PUBLIC_KEY_BYTES]), UnlockError> {
    let private = fresh_private_key()?;
    let public = private
        .compute_public_key()
        .map_err(|_| UnlockError::CryptoFailed)?;
    let public = public
        .as_ref()
        .try_into()
        .map_err(|_| UnlockError::InvalidPublicKey)?;
    Ok((private, public))
}

/// Decodes an uncompressed P-256 public key. Whether it is a point on the curve
/// is checked when it is used.
fn decode_public_key(value: &str) -> Result<[u8; P256_PUBLIC_KEY_BYTES], UnlockError> {
    let bytes: [u8; P256_PUBLIC_KEY_BYTES] = decode_fixed_b64(value, "public_key")?;
    if bytes[0] != 4 {
        return Err(UnlockError::InvalidPublicKey);
    }
    Ok(bytes)
}

/// The hash of the new device's public key that the QR code carries.
fn new_device_key_hash(key: &[u8; P256_PUBLIC_KEY_BYTES]) -> [u8; 32] {
    Sha256::new()
        .chain_update(NEW_DEVICE_KEY_DOMAIN)
        .chain_update(key)
        .finalize()
        .into()
}

/// Accepts a web origin as a browser spells it: `https://`, a lowercase host and
/// an optional port.
fn validate_origin(origin: &str) -> Result<(), UnlockError> {
    let host = origin
        .strip_prefix("https://")
        .ok_or(UnlockError::InvalidQrCode)?;
    let allowed =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-:[]".contains(&byte);
    if host.is_empty() || origin.len() > MAX_ORIGIN_BYTES || !host.bytes().all(allowed) {
        return Err(UnlockError::InvalidQrCode);
    }
    Ok(())
}

/// The new device's side of one request. It holds the one-time private key and
/// the QR secret in memory; [`Self::open`] consumes it.
pub struct QrNewDevice {
    /// Account of this device's session.
    account_id: String,
    /// This device.
    device_id: String,
    /// The start message.
    message: QrStart,
    /// The one-time public key, as bytes.
    public_key: [u8; P256_PUBLIC_KEY_BYTES],
    /// The one-time private key.
    private_key: EphemeralKey,
    /// The secret only the QR code carries.
    secret: SecretBytes,
    /// Local time at which the request ends.
    deadline: i64,
    /// The server's expiry, once its record was accepted.
    expires_at: Option<i64>,
}

impl std::fmt::Debug for QrNewDevice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QrNewDevice")
            .field("request_id", &self.message.request_id)
            .field("device_id", &self.device_id)
            .field("record_accepted", &self.expires_at.is_some())
            .finish_non_exhaustive()
    }
}

impl QrNewDevice {
    /// Starts a request for `device_id` of `account_id`.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidIdentifier`] for a malformed identifier or
    /// device name, or [`UnlockError::CryptoFailed`] if key generation fails.
    pub fn start(
        account_id: &str,
        device_id: &str,
        device_name: &str,
        now: i64,
    ) -> Result<Self, UnlockError> {
        validate_id(account_id)?;
        validate_id(device_id)?;
        validate_device_name(device_name)?;
        let (private_key, public_key) = one_time_key()?;
        let mut secret = SecretBytes::zeroed();
        // Straight from the operating system: the seeded generator keeps what it
        // draws, and the state that can draw it again, in memory.
        crate::os_random::fill(secret.as_mut_slice()).map_err(|_| UnlockError::CryptoFailed)?;
        Ok(Self {
            account_id: account_id.to_owned(),
            device_id: device_id.to_owned(),
            message: QrStart {
                purpose: QrPurpose::VaultUnlock,
                request_id: crate::os_random::base64url::<REQUEST_ID_BYTES>()
                    .map_err(|_| UnlockError::CryptoFailed)?,
                device_name: device_name.to_owned(),
                public_key: B64.encode(public_key),
            },
            public_key,
            private_key,
            secret,
            deadline: now.saturating_add(QR_LIFETIME_SECS),
            expires_at: None,
        })
    }

    /// The message to send to the server.
    #[must_use]
    pub const fn message(&self) -> &QrStart {
        &self.message
    }

    /// Local Unix time at which the request ends, for the countdown.
    #[must_use]
    pub const fn deadline(&self) -> i64 {
        self.deadline
    }

    /// The text of the QR code for the app served at `origin`. It contains the QR
    /// secret: draw it, and send it nowhere.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidQrCode`] if `origin` is not an HTTPS origin.
    pub fn qr_text(&self, origin: &str) -> Result<Zeroizing<String>, UnlockError> {
        validate_origin(origin)?;
        let secret = Zeroizing::new(B64.encode(self.secret.as_slice()));
        let hash = B64.encode(new_device_key_hash(&self.public_key));
        let parts = [
            origin,
            QR_PATH,
            "v=1&r=",
            &self.message.request_id,
            "&h=",
            &hash,
            "&s=",
            &secret,
        ];
        // Sized first, so that no partial copy of the secret is left behind.
        let mut text = Zeroizing::new(String::with_capacity(
            parts.iter().map(|part| part.len()).sum(),
        ));
        for part in parts {
            text.push_str(part);
        }
        Ok(text)
    }

    /// Takes the server's record of this request, once.
    ///
    /// # Errors
    /// Returns [`UnlockError::RequestMismatch`] if the record is not exactly this
    /// request from this account and device, or a second record, and another
    /// [`UnlockError`] if it is malformed.
    pub fn accept_record(&mut self, record: &QrRequest) -> Result<(), UnlockError> {
        if self.expires_at.is_some() {
            return Err(UnlockError::RequestMismatch);
        }
        record.validate()?;
        let echoed = QrStart {
            purpose: record.purpose,
            request_id: record.request_id.clone(),
            device_name: record.device_name.clone(),
            public_key: record.public_key.clone(),
        };
        if echoed != self.message
            || record.account_id != self.account_id
            || record.device_id != self.device_id
        {
            return Err(UnlockError::RequestMismatch);
        }
        self.expires_at = Some(record.expires_at);
        Ok(())
    }

    /// Opens the account key from `answer` and ends the request, whatever the
    /// outcome.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if no record was accepted, `now` is before the
    /// request started or past its local deadline, or the answer is malformed,
    /// changed or not made with this code.
    pub fn open(self, answer: &QrAnswer, now: i64) -> Result<AccountDek, UnlockError> {
        let expires_at = self.expires_at.ok_or(UnlockError::RequestMismatch)?;
        // The server's expiry is on the server's clock; only the local start and
        // deadline are compared with this device's time. A time before the start
        // is a wrong or missing one, which must not turn the deadline off.
        let started = self.deadline.saturating_sub(QR_LIFETIME_SECS);
        if now < started || now > self.deadline.saturating_add(QR_CLOCK_SKEW_SECS) {
            return Err(UnlockError::Expired);
        }
        validate_id(&answer.approver_device_id)?;
        if answer.request_id != self.message.request_id
            || answer.expires_at != expires_at
            || answer.approver_device_id == self.device_id
        {
            return Err(UnlockError::RequestMismatch);
        }
        let approver_key = decode_public_key(&answer.public_key)?;
        let nonce = decode_fixed_b64(&answer.nonce, "nonce")?;
        let ciphertext: [u8; WRAP_CIPHERTEXT_BYTES] =
            decode_fixed_b64(&answer.ciphertext, "ciphertext")?;
        let binding = Binding {
            purpose: self.message.purpose,
            account_id: &self.account_id,
            request_id: &self.message.request_id,
            device_id: &self.device_id,
            approver_device_id: &answer.approver_device_id,
        };
        agree_once(
            self.private_key,
            &approver_key,
            UnlockError::AuthenticationFailed,
            |shared| {
                Seal::derive(
                    shared,
                    &self.secret,
                    &self.public_key,
                    &approver_key,
                    &binding,
                    expires_at,
                )
            },
        )?
        .decrypt(nonce, &ciphertext)
    }
}

/// A scanned QR code: which request it is, which key to expect and the secret.
pub struct QrScan {
    /// The request the code names.
    request_id: String,
    /// Hash of the new device's public key.
    key_hash: [u8; 32],
    /// The secret only the QR code carries.
    secret: SecretBytes,
}

impl std::fmt::Debug for QrScan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QrScan")
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

impl QrScan {
    /// Reads the text of a QR code. Only a code for the app served at
    /// `own_origin` is accepted. The caller wipes `text`, which holds the secret.
    ///
    /// # Errors
    /// Returns [`UnlockError::WrongServer`] for a code of another origin, or
    /// [`UnlockError::InvalidQrCode`] for any other text.
    pub fn parse(text: &str, own_origin: &str) -> Result<Self, UnlockError> {
        validate_origin(own_origin)?;
        if text.len() > MAX_QR_TEXT_BYTES {
            return Err(UnlockError::InvalidQrCode);
        }
        let Some(values) = text
            .strip_prefix(own_origin)
            .and_then(|rest| rest.strip_prefix(QR_PATH))
        else {
            let elsewhere = text
                .split_once(QR_PATH)
                .is_some_and(|(origin, _)| origin != own_origin && validate_origin(origin).is_ok());
            return Err(if elsewhere {
                UnlockError::WrongServer
            } else {
                UnlockError::InvalidQrCode
            });
        };
        // Exactly these four, in this order.
        let mut values = values.split('&');
        let mut next = |name: &str| {
            values
                .next()
                .and_then(|part| part.strip_prefix(name))
                .ok_or(UnlockError::InvalidQrCode)
        };
        let version = next("v=")?;
        let request_id = next("r=")?;
        let key_hash = next("h=")?;
        let secret = next("s=")?;
        if version != "1" || values.next().is_some() {
            return Err(UnlockError::InvalidQrCode);
        }
        decode_fixed_b64::<REQUEST_ID_BYTES>(request_id, "request_id")
            .map_err(|_| UnlockError::InvalidQrCode)?;
        Ok(Self {
            request_id: request_id.to_owned(),
            key_hash: decode_fixed_b64(key_hash, "key_hash")
                .map_err(|_| UnlockError::InvalidQrCode)?,
            secret: decode_secret(secret)?,
        })
    }

    /// The request to fetch from the server.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}

/// Decodes the QR secret without leaving copies of it in memory.
fn decode_secret(value: &str) -> Result<SecretBytes, UnlockError> {
    let bytes = Zeroizing::new(B64.decode(value).map_err(|_| UnlockError::InvalidQrCode)?);
    let canonical = Zeroizing::new(B64.encode(bytes.as_slice()));
    if bytes.len() != QR_SECRET_BYTES || canonical.as_str() != value {
        return Err(UnlockError::InvalidQrCode);
    }
    let mut secret = SecretBytes::zeroed();
    secret.copy_from_slice(&bytes);
    Ok(secret)
}

/// A request the phone checked, ready for the user's confirmation.
pub struct QrReview {
    /// The server's record.
    record: QrRequest,
    /// The new device's public key, matched against the QR code.
    new_device_key: [u8; P256_PUBLIC_KEY_BYTES],
    /// The secret only the QR code carries.
    secret: SecretBytes,
}

impl std::fmt::Debug for QrReview {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QrReview")
            .field("request_id", &self.record.request_id)
            .field("device_id", &self.record.device_id)
            .finish_non_exhaustive()
    }
}

impl QrReview {
    /// Name of the new device, for the confirmation. The new device chose it.
    #[must_use]
    pub fn device_name(&self) -> &str {
        &self.record.device_name
    }

    /// Network address of the new device as the server saw it, for the
    /// confirmation.
    #[must_use]
    pub fn source_address(&self) -> &str {
        &self.record.source_address
    }

    /// Server time the request ends.
    #[must_use]
    pub const fn expires_at(&self) -> i64 {
        self.record.expires_at
    }
}

/// The phone's side: checks scanned requests and approves each at most once.
#[derive(Debug)]
pub struct QrApprover {
    /// Account of this device's session.
    account_id: String,
    /// This device.
    device_id: String,
    /// Requests approved here, with the time of approval.
    used: Vec<(String, i64)>,
}

impl QrApprover {
    /// An approver for `device_id` of `account_id`.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidIdentifier`] for a malformed identifier.
    pub fn new(account_id: &str, device_id: &str) -> Result<Self, UnlockError> {
        validate_id(account_id)?;
        validate_id(device_id)?;
        Ok(Self {
            account_id: account_id.to_owned(),
            device_id: device_id.to_owned(),
            used: Vec::new(),
        })
    }

    /// Checks that `record` is the request `scan` came from, that it belongs to
    /// this account and another device, and that it is still open.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if any of that does not hold, or the request was
    /// already approved here.
    pub fn review(
        &self,
        scan: QrScan,
        record: &QrRequest,
        now: i64,
    ) -> Result<QrReview, UnlockError> {
        self.refuse_used(&scan.request_id, now)?;
        record.validate()?;
        let new_device_key = decode_public_key(&record.public_key)?;
        // The server never sees the hash it is compared with, so it cannot learn
        // anything from how long the comparison takes.
        if record.request_id != scan.request_id
            || record.account_id != self.account_id
            || record.device_id == self.device_id
            || new_device_key_hash(&new_device_key) != scan.key_hash
        {
            return Err(UnlockError::RequestMismatch);
        }
        check_open(record.expires_at, now)?;
        Ok(QrReview {
            record: record.clone(),
            new_device_key,
            secret: scan.secret,
        })
    }

    /// Seals `account_dek` for the reviewed request. Call it only after the user
    /// confirmed, and send the approval only with the passkey proof bound to its
    /// [`QrApproval::digest`]. The request counts as used from here on, even if
    /// sealing fails.
    ///
    /// # Errors
    /// Returns [`UnlockError::RequestMismatch`] for a review of another account's
    /// request or of this device's own, [`UnlockError::Expired`] or
    /// [`UnlockError::AlreadyUsed`], or [`UnlockError::InvalidPublicKey`] if the
    /// new device's key is not a point on the curve.
    pub fn approve(
        &mut self,
        review: QrReview,
        account_dek: &AccountDek,
        now: i64,
    ) -> Result<QrApproval, UnlockError> {
        let QrReview {
            record,
            new_device_key,
            secret,
        } = review;
        // Checked again here: the review may come from another approver.
        if record.account_id != self.account_id || record.device_id == self.device_id {
            return Err(UnlockError::RequestMismatch);
        }
        self.refuse_used(&record.request_id, now)?;
        check_open(record.expires_at, now)?;
        self.used
            .retain(|(_, at)| now.saturating_sub(*at) <= QR_USED_RETENTION_SECS);
        self.used.push((record.request_id.clone(), now));

        let (private_key, public_key) = one_time_key()?;
        let binding = Binding {
            purpose: record.purpose,
            account_id: &self.account_id,
            request_id: &record.request_id,
            device_id: &record.device_id,
            approver_device_id: &self.device_id,
        };
        let seal = agree_once(
            private_key,
            &new_device_key,
            UnlockError::InvalidPublicKey,
            |shared| {
                Seal::derive(
                    shared,
                    &secret,
                    &new_device_key,
                    &public_key,
                    &binding,
                    record.expires_at,
                )
            },
        )?;
        let nonce =
            crate::os_random::array::<WRAP_NONCE_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;
        Ok(QrApproval {
            request_id: record.request_id.clone(),
            public_key: B64.encode(public_key),
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(seal.encrypt(nonce, account_dek)?),
        })
    }

    /// Refuses a request that was approved here.
    fn refuse_used(&self, request_id: &str, now: i64) -> Result<(), UnlockError> {
        let used = self
            .used
            .iter()
            .any(|(id, at)| id == request_id && now.saturating_sub(*at) <= QR_USED_RETENTION_SECS);
        if used {
            return Err(UnlockError::AlreadyUsed);
        }
        Ok(())
    }
}

/// Refuses a request that has ended, or that ends later than a request made now
/// could.
fn check_open(expires_at: i64, now: i64) -> Result<(), UnlockError> {
    let latest = now
        .saturating_add(QR_LIFETIME_SECS)
        .saturating_add(QR_CLOCK_SKEW_SECS);
    if now > expires_at.saturating_add(QR_CLOCK_SKEW_SECS) || expires_at > latest {
        return Err(UnlockError::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The sealing steps against the vector in `contracts/vectors/secrets`,
    //! which another implementation produced.

    use super::*;
    use serde_json::Value;

    /// The checked-in vector.
    const VECTOR: &str = include_str!("../../../../../contracts/vectors/secrets/qr-unlock-v1.json");

    /// [`QrApprover`] never approves its own device, so such an answer is sealed
    /// by hand here: it must be refused although it would decrypt.
    #[test]
    fn a_new_device_refuses_an_answer_sealed_in_its_own_name() {
        let mut laptop = QrNewDevice::start("account", "laptop", "Laptop", 0).unwrap();
        let start = laptop.message().clone();
        let record = QrRequest {
            purpose: start.purpose,
            request_id: start.request_id.clone(),
            account_id: "account".to_owned(),
            device_id: "laptop".to_owned(),
            device_name: start.device_name,
            public_key: start.public_key,
            source_address: "192.0.2.1".to_owned(),
            created_at: 0,
            expires_at: QR_LIFETIME_SECS,
        };
        laptop.accept_record(&record).unwrap();
        let (private_key, public_key) = one_time_key().unwrap();
        let binding = Binding {
            purpose: record.purpose,
            account_id: "account",
            request_id: &record.request_id,
            device_id: "laptop",
            approver_device_id: "laptop",
        };
        let seal = agree_once(
            private_key,
            &laptop.public_key,
            UnlockError::InvalidPublicKey,
            |shared| {
                Seal::derive(
                    shared,
                    &laptop.secret,
                    &laptop.public_key,
                    &public_key,
                    &binding,
                    record.expires_at,
                )
            },
        )
        .unwrap();
        let nonce = [1; WRAP_NONCE_BYTES];
        let key = AccountDek::from_bytes([2; KEY_BYTES]);
        let answer = QrAnswer {
            request_id: record.request_id.clone(),
            approver_device_id: "laptop".to_owned(),
            public_key: B64.encode(public_key),
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(seal.encrypt(nonce, &key).unwrap()),
            expires_at: record.expires_at,
        };
        assert!(matches!(
            laptop.open(&answer, 1),
            Err(UnlockError::RequestMismatch)
        ));
    }

    /// Every request and every approval draws fresh random values: request ID,
    /// QR secret, key pairs and nonce.
    #[test]
    fn every_request_and_approval_is_fresh() {
        let start = || QrNewDevice::start("account", "laptop", "Laptop", 0).unwrap();
        let (a, b) = (start(), start());
        assert_ne!(a.message.request_id, b.message.request_id);
        assert_ne!(a.message.request_id, B64.encode([0; REQUEST_ID_BYTES]));
        assert_ne!(a.message.public_key, b.message.public_key);
        assert_ne!(*a.secret, *b.secret);
        assert_ne!(*a.secret, [0; QR_SECRET_BYTES]);
        let approve = || {
            let mut laptop = start();
            let message = laptop.message().clone();
            let record = QrRequest {
                purpose: message.purpose,
                request_id: message.request_id,
                account_id: "account".to_owned(),
                device_id: "laptop".to_owned(),
                device_name: message.device_name,
                public_key: message.public_key,
                source_address: "192.0.2.1".to_owned(),
                created_at: 0,
                expires_at: QR_LIFETIME_SECS,
            };
            laptop.accept_record(&record).unwrap();
            let text = laptop.qr_text("https://a.example").unwrap();
            let mut phone = QrApprover::new("account", "phone").unwrap();
            let scan = QrScan::parse(&text, "https://a.example").unwrap();
            let review = phone.review(scan, &record, 1).unwrap();
            phone
                .approve(review, &AccountDek::from_bytes([1; KEY_BYTES]), 2)
                .unwrap()
        };
        let (x, y) = (approve(), approve());
        assert_ne!(x.nonce, y.nonce);
        assert_ne!(x.nonce, B64.encode([0; WRAP_NONCE_BYTES]));
        assert_ne!(x.public_key, y.public_key);
    }

    /// Every derived value matches the vector that Node's own crypto produced.
    #[test]
    fn the_core_agrees_with_the_contract_vector() {
        let vector: Value = serde_json::from_str(VECTOR).unwrap();
        let text = |name: &str| vector[name].as_str().unwrap();
        let hex = |name: &str| {
            let mut bytes = vec![0; text(name).len() / 2];
            base16ct::lower::decode(text(name), &mut bytes).unwrap();
            bytes
        };
        let new_device_key = decode_public_key(text("new_device_public_key")).unwrap();
        let approver_key = decode_public_key(text("approver_public_key")).unwrap();
        let secret: [u8; QR_SECRET_BYTES] = hex("qr_secret_hex").try_into().unwrap();
        let expires_at = vector["expires_at"].as_i64().unwrap();

        let scan = QrScan::parse(text("qr_text"), text("origin")).unwrap();
        assert_eq!(scan.request_id(), text("request_id"));
        assert_eq!(*scan.secret, secret);
        assert_eq!(scan.key_hash, new_device_key_hash(&new_device_key));
        assert_eq!(B64.encode(scan.key_hash), text("new_device_key_hash"));

        let binding = Binding {
            purpose: QrPurpose::VaultUnlock,
            account_id: text("account_id"),
            request_id: text("request_id"),
            device_id: text("device_id"),
            approver_device_id: text("approver_device_id"),
        };
        assert_eq!(binding.purpose.as_str(), text("purpose"));
        assert_eq!(binding.info(), text("key_info"));
        let seal = Seal::derive(
            &hex("shared_secret_hex"),
            &secret,
            &new_device_key,
            &approver_key,
            &binding,
            expires_at,
        )
        .unwrap();
        assert_eq!(seal.key.as_slice(), hex("sealing_key_hex"));
        assert_eq!(seal.aad, text("aad"));

        let nonce = decode_fixed_b64(text("nonce"), "nonce").unwrap();
        let account_key = AccountDek::from_bytes(hex("account_key_hex").try_into().unwrap());
        let ciphertext = seal.encrypt(nonce, &account_key).unwrap();
        assert_eq!(B64.encode(&ciphertext), text("ciphertext"));
        let opened = seal.decrypt(nonce, &ciphertext).unwrap();
        assert_eq!(opened.as_bytes(), account_key.as_bytes());

        let approval = QrApproval {
            request_id: text("request_id").to_owned(),
            public_key: text("approver_public_key").to_owned(),
            nonce: text("nonce").to_owned(),
            ciphertext: text("ciphertext").to_owned(),
        };
        assert_eq!(approval.digest(), text("approval_digest"));
    }
}
